import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import type { Vm, VmOpenAgyInfo } from '@/types/panel-vm'
import { renderToStaticMarkup } from 'react-dom/server'
import { describe, expect, it } from 'vitest'
import { credEndpointOf, credTypeOf, supportsOfficialCc } from '@/lib/cred-type'
import {
  isDockerGeminiVm,
  isGeminiVm,
  isHostGeminiVm,
  kindFromModel,
  platformLabel,
  slotCodeOf,
  vmKindOf,
} from '@/lib/vm-kind'
import { accountStatus, availabilityStateOf, mainPoolOf } from '@/lib/vm-status'
import { Tabs } from '@/components/ui/tabs'
import { parseGeminiAccountImportText } from '@/features/import/gemini-account-import'
import {
  resolveCreateVmDefaults,
  resolveCreateVmRuntime,
} from './create-vm-form'
import { slotKernel } from './dataplane-contract'
import { VmOverviewTab } from './detail-overview-tab'
import { VmTestPanel } from './detail-test-tab'
import {
  GeminiFamilyMiniStrip,
  GeminiQuotaOverviewPanel,
} from './gemini-account-quota'
import { GeminiDockerLogin } from './gemini-docker-login'
import { geminiSlot } from './gemini-slot'
import { normalizeVmConfig } from './machine-spec'
import { mergeSeatVm } from './use-pool-seat-stream'
import { geminiTestModels, useVmTestChat } from './use-vm-test-chat'
import { DockerGeminiChips } from './vm-account-identity'
import { allowedAction, slotAction, slotQuota } from './vm-brief-model'
import { vmDetailTabs, vmPermsFor } from './vm-perms'
import { rackCapacity, vmWindows } from './vm-rack-model'
import { VmSchedulingBlock } from './vm-scheduling'
import { draftOf, overrideCount, patchOf } from './vm-scheduling-model'
import { filterVms } from './vm-table'

const info: VmOpenAgyInfo = {
  auth_state: 'authorized',
  auth_method: 'oauth',
  email: 'gemini@example.com',
  principal_email: null,
  project_id: null,
  plan: 'Google AI Pro',
  models: ['gemini-custom', 'gemini-3-flash'],
  models_discovered: true,
  runtime_ready: true,
  billing_ready: true,
  kernel_backend: 'open_agy',
  docker_slot: true,
  credential_generation: 1,
  authorized_at: null,
  last_checked_at: null,
  last_error: null,
}
const docker: Vm = {
  id: 'vm-02',
  slot_seq: 2,
  platform: 'google',
  family: 'gemini',
  dataplane: 'open_agy',
  runtime_type: 'docker',
  open_agy: info,
  has_token: true,
}
const host = geminiSlot({
  id: 'host',
  name: 'Host Gemini',
  proxy_id: 'proxy-01',
  auth_state: 'authorized',
  auth_method: 'oauth',
  runtime_ready: true,
  billing_ready: true,
  kernel_version: '0.3.0',
  created_at: null,
  updated_at: null,
  models: ['gemini-3-flash'],
  account: null,
})

function TestPanel({ vm }: { vm: Vm }) {
  const props = useVmTestChat(vm)
  return <VmTestPanel vm={vm} credType={credTypeOf(vm)} {...props} />
}

describe('Docker Open AGY slots', () => {
  it('groups host and Docker together but keeps the host API discriminator exclusive', () => {
    expect(filterVms([host, docker, { id: 'a' }], '', 'all', 'gemini')).toEqual(
      [host, docker]
    )
    expect(filterVms([host, docker], '', 'all', 'claude')).toEqual([])
    expect(filterVms([host, docker], 'Open AGY', 'all')).toEqual([docker])
    expect(isGeminiVm(host)).toBe(true)
    expect(isHostGeminiVm(host)).toBe(true)
    expect(isDockerGeminiVm(host)).toBe(false)
    expect(isDockerGeminiVm(docker)).toBe(true)
    expect(isHostGeminiVm(docker)).toBe(false)
    expect(mainPoolOf(docker)).toBe('google')
    expect(slotCodeOf(docker)).toBe('g-02')
  })

  it('recognizes all supported Gemini hints and never exposes Claude quota or bootstrap', () => {
    for (const hint of [
      { platform: 'google' },
      { platform: 'gemini' },
      { family: 'gemini' },
      { kind: 'gemini' },
      { dataplane: 'open_agy' as const },
      { open_agy: info },
    ]) {
      expect(vmKindOf({ id: 'slot', ...hint })).toBe('gemini')
    }
    expect(kindFromModel('gemini-3-flash', 'openai')).toBe('gemini')
    expect(kindFromModel('', 'google')).toBe('gemini')
    expect(platformLabel(docker)).toBe('Gemini')
    expect(slotKernel(docker).label).toBe('Open AGY')
    expect(credEndpointOf(docker)).toBe('oauth')
    expect(supportsOfficialCc(docker)).toBe(false)
    expect(vmWindows(docker, Date.now()).map((w) => w.key)).toEqual([
      '5h',
      '7d',
    ])
    expect(vmWindows(docker, Date.now()).every((w) => w.pct === null)).toBe(
      true
    )
    expect(slotQuota(docker, Date.now())).toMatchObject({
      kind: 'text',
      title: '已发现 2 个模型',
    })
    const chips = renderToStaticMarkup(<DockerGeminiChips vm={docker} />)
    expect(chips).toContain('Gemini')
    expect(chips).toContain('Docker')
    expect(renderToStaticMarkup(<DockerGeminiChips vm={host} />)).toBe('')
  })

  it('uses only Google live counters and separates in-flight requests from active sessions', () => {
    const slot: Vm = { ...docker, max_concurrency: 5, session_max: 10 }
    const frame = {
      seats: { [slot.id]: { seats_used: 2, seats_max: 2, queue_depth: 8 } },
      queue_max: 10,
      global_queue_depth: 0,
      ts: 1,
    }
    expect(mergeSeatVm(slot, frame)).toBe(slot)
    const update = {
      ...frame,
      gemini_seats: {
        [slot.id]: {
          seats_used: 1,
          seats_max: 4,
          inflight: 1,
          active_sessions: 3,
          queue_depth: 0,
        },
      },
    }
    const live = mergeSeatVm(slot, update)
    expect(live).toMatchObject({
      inflight: 1,
      session_active: 3,
      session_max: 10,
      queue_depth: 0,
    })
    expect(rackCapacity(live)).toEqual({ kind: 'gemini', used: 1, max: 4 })
    expect(mergeSeatVm(live, update)).toBe(live)
    expect(mergeSeatVm(live, { ...frame, gemini_seats: {} }).inflight).toBe(0)
    expect(mergeSeatVm(host, update)).toBe(host)
  })

  it('overrides CRAG and unsupported runtimes when switching to Google', () => {
    const input = {
      vmCfg: normalizeVmConfig({ default_kernel: 'crag-debian13' }),
      platformOverride: 'google',
      dataplaneOverride: 'crag',
      kernelOverride: null,
      localeOverride: null,
      regionOverride: null,
      cragDisabledReason: null,
    } as const
    expect(resolveCreateVmDefaults(input)).toMatchObject({
      dataplane: 'open_agy',
      memory: '1g',
      kernel: 'ubuntu-24.04',
      cragOsSelected: false,
      cragOsDisabledReason: 'CRAG Debian 13 仅支持 Claude / CRAG 槽位',
    })
    expect(
      resolveCreateVmDefaults({ ...input, memoryOverride: '256m' }).memory
    ).toBe('1g')
    expect(
      resolveCreateVmDefaults({ ...input, memoryOverride: '2g' }).memory
    ).toBe('2g')
    for (const runtimeOverride of ['host', 'kvm', null] as const) {
      expect(
        resolveCreateVmRuntime({
          platform: 'google',
          defaultRuntime: 'kvm',
          runtimeOverride,
          kvmBlocked: false,
        })
      ).toBe('docker')
    }
  })

  it('reads the Google JSON expiry_date field in milliseconds', () => {
    const parsed = parseGeminiAccountImportText(
      JSON.stringify({
        access_token: 'example-access',
        expiry_date: 1893456000000,
      })
    )
    expect(parsed.accounts[0].oauth_account).toMatchObject({
      expiry_timestamp: 1893456000,
    })
  })

  it('limits detail tabs and credential actions by role', () => {
    expect(vmDetailTabs(vmPermsFor('admin'), docker)).toEqual([
      'overview',
      'account',
      'proxy',
      'test',
      'ops',
    ])
    expect(vmDetailTabs(vmPermsFor('user'), docker)).toEqual([
      'overview',
      'account',
      'test',
    ])
    const render = (role: string) =>
      renderToStaticMarkup(
        <QueryClientProvider client={new QueryClient()}>
          <GeminiDockerLogin vm={docker} perms={vmPermsFor(role)} />
        </QueryClientProvider>
      )
    const html = render('admin')
    for (const label of [
      'Google OAuth',
      'RT 或 JSON',
      '刷新账号与模型',
      '清除凭据',
      'gemini@example.com',
      'Google AI Pro',
      'gemini-custom',
    ])
      expect(html).toContain(label)
    const owner = render('user')
    expect(owner).toContain('刷新账号与模型')
    expect(owner).toContain('导入账号')
    expect(owner).not.toMatch(/生成授权链接|清除凭据|Google OAuth/)
    expect(render('super')).not.toMatch(
      /生成授权链接|清除凭据|刷新账号与模型|导入账号/
    )
  })

  it('prefers discovered models, deduplicates defaults and requires authorized state for testing', () => {
    expect(geminiTestModels(info.models).map((m) => m.id)).toEqual([
      'gemini-custom',
      'gemini-3-flash',
      'gemini-2.5-flash',
      'gemini-2.5-pro',
      'gemini-3-pro',
    ])
    expect(geminiTestModels()[0].id).toBe('gemini-2.5-flash')
    const render = (vm: Vm) =>
      renderToStaticMarkup(
        <QueryClientProvider client={new QueryClient()}>
          <TestPanel vm={vm} />
        </QueryClientProvider>
      )
    const html = render(docker)
    expect(html).toContain('Google OAuth · Open AGY')
    const disabledTest = /<button[^>]* disabled=""[^>]*><span[^>]*>开始测试/
    expect(html).not.toMatch(/Claude Code|思考预算|思考档位/)
    expect(html).not.toMatch(disabledTest)
    const expired: Vm = {
      ...docker,
      open_agy: { ...info, auth_state: 'reauth_required' },
    }
    expect(availabilityStateOf(expired)).toBe('unavailable')
    expect(accountStatus(expired).text).toBe('需重新授权')
    expect(slotAction(expired).kind).toBe('reauth')
    expect(allowedAction(expired, vmPermsFor('user')).kind).toBe('reauth')
    expect(allowedAction(expired, vmPermsFor('super')).kind).toBe('switch')
    expect(render(expired)).toMatch(disabledTest)
  })

  it('labels host Open AGY environments as Open AGY while preserving CRAGGemini for commercial hosts', () => {
    const baseEnv = {
      id: 'gemini-host-1',
      name: 'host@example.com',
      proxy_id: 'px-1',
      auth_state: 'authorized' as const,
      auth_method: 'oauth' as const,
      runtime_ready: true,
      billing_ready: true,
      kernel_version: '0.1.0',
      created_at: null,
      updated_at: null,
      models: ['gemini-4-neon'],
      account: null,
    }
    const openAgyHostVm = geminiSlot(baseEnv, {
      available: true,
      payload_mode: 'open_agy',
      kernel_backend: 'open_agy',
      environments: [baseEnv],
    })
    expect(isHostGeminiVm(openAgyHostVm)).toBe(true)
    expect(isDockerGeminiVm(openAgyHostVm)).toBe(false)
    expect(slotKernel(openAgyHostVm)).toEqual({
      label: 'Open AGY',
      title: '内核：Open AGY · 宿主机 0.1.0',
    })

    const cragHostVm = geminiSlot(baseEnv, {
      available: true,
      payload_mode: 'crag_subscription',
      kernel_backend: 'craggemini',
      environments: [baseEnv],
    })
    expect(slotKernel(cragHostVm)).toEqual({
      label: 'CRAGGemini',
      title: '内核：CRAGGemini 0.1.0',
    })
  })

  it('surfaces 5h/7d windows and Claude, Gemini and Banana family quotas on Docker Open AGY slots', () => {
    const now = Date.parse('2026-12-29T00:00:00Z')
    const reset5h = '2026-12-29T04:00:00Z'
    const reset7d = '2027-01-04T00:00:00Z'
    const quotedDocker: Vm = {
      ...docker,
      open_agy: {
        ...info,
        project_id: 'proj-docker-123',
        plan: 'Google AI Pro',
        credits: [{ type: 'GOOGLE_ONE_AI', amount: '1200' }],
        models: [
          'gemini-4-neon',
          'claude-sonnet-4-6',
          'gemini-3.1-flash-image',
        ],
        quotas: [
          {
            model: 'gemini-4-neon',
            remaining_fraction: 0.85,
            reset_at: reset5h,
          },
          {
            model: 'claude-sonnet-4-6',
            remaining_fraction: 0.6,
            reset_at: reset5h,
          },
          {
            model: 'gemini-3.1-flash-image',
            remaining_fraction: 0.4,
            reset_at: reset7d,
          },
        ],
        quota_groups: [
          {
            name: 'Gemini',
            windows: [
              {
                id: 'gemini-5h',
                period: '5h',
                remaining_fraction: 0.85,
                reset_at: reset5h,
              },
              {
                id: 'gemini-weekly',
                period: 'weekly',
                remaining_fraction: 0.92,
                reset_at: reset7d,
              },
            ],
          },
          {
            name: 'Claude / 3P',
            windows: [
              {
                id: '3p-5h',
                period: '5h',
                remaining_fraction: 0.6,
                reset_at: reset5h,
              },
              {
                id: '3p-weekly',
                period: 'weekly',
                remaining_fraction: 0.75,
                reset_at: reset7d,
              },
            ],
          },
        ],
        quota_status: {
          state: 'available',
          probe_supported: true,
          model_count: 3,
          available_count: 3,
          exhausted_models: [],
          unknown_count: 0,
          reset_at: null,
          checked_at: '2026-12-28T23:55:00Z',
          snapshot_state: 'fresh',
        },
      },
    }

    const windows = vmWindows(quotedDocker, now)
    expect(windows.map((w) => w.key)).toEqual(['5h', '7d'])
    expect(windows[0].pct).toBeCloseTo(15, 5)
    expect(windows[1].pct).toBeCloseTo(8, 5)

    const quota = slotQuota(quotedDocker, now)
    expect(quota.kind).toBe('readings')
    if (quota.kind === 'readings') {
      expect(quota.items.map((i) => [i.key, Math.round(i.left ?? -1)])).toEqual(
        [
          ['gemini_5h', 85],
          ['gemini_7d', 92],
          ['claude_5h', 60],
          ['claude_7d', 75],
        ]
      )
    }

    const strip = renderToStaticMarkup(
      <GeminiFamilyMiniStrip vm={quotedDocker} now={now} />
    )
    expect(strip).toContain('60%')
    expect(strip).toContain('85%')
    expect(strip).toContain('40%')

    const overview = renderToStaticMarkup(
      <GeminiQuotaOverviewPanel vm={quotedDocker} now={now} />
    )
    expect(overview).toContain('data-gemini-quota-group="gemini"')
    expect(overview).toContain('data-gemini-quota-group="claude"')
    expect(overview).toContain('Gemini 额度')
    expect(overview).toContain('Claude 额度')
    expect(overview).toContain('Gemini 5H 窗口剩余')
    expect(overview).toContain('Gemini 7D 窗口剩余')
    expect(overview).toContain('Claude 5H 窗口剩余')
    expect(overview).toContain('Claude 7D 窗口剩余')
    expect(overview).toContain('85%')
    expect(overview).toContain('92%')
    expect(overview).toContain('60%')
    expect(overview).toContain('75%')
    expect(overview).toContain('Claude')
    expect(overview).toContain('Gemini')
    expect(overview).toContain('Banana')
    expect(overview).toContain('proj-docker-123')
  })

  it('shows admin scheduling, membership and memory on the Docker overview', () => {
    const qc = new QueryClient()
    qc.setQueryData(['panel', 'me'], { role: 'admin' })
    const html = renderToStaticMarkup(
      <QueryClientProvider client={qc}>
        <Tabs defaultValue='overview'>
          <VmOverviewTab
            vm={docker}
            acc={{}}
            proxy={{}}
            now={0}
            cost={{ today: 0, w: 0, tok: 0, total: 0, req: 0 }}
            split={null}
            conc={{ max: 7, inf: 1, cooling: false, title: '' }}
            rpm={null}
            today={{ requests: 0, input: 0, output: 0 }}
          />
        </Tabs>
      </QueryClientProvider>
    )
    for (const label of [
      '调度配置',
      '同时请求数',
      '1/7',
      '内存',
      '活跃对话窗口上限',
      '调度优先级',
      '同级权重',
      '工作时段',
      '把本槽加入或移出分组池',
    ]) {
      expect(html).toContain(label)
    }
    expect(html).not.toContain('每分钟请求数')
  })

  it('serializes all five Open AGY knobs and clears even a manual weight of 10', () => {
    const vm = { ...docker, rpm_override: true, max_rpm: 90 }
    const draft = draftOf(vm)
    expect(overrideCount(vm)).toBe(0)
    const hours = { start: '09:30', end: '17:00', days: [1, 2, 3, 4, 5] }
    const values = {
      max_concurrency: 37,
      max_sessions: 0,
      schedule_level: 10,
      weight: 10,
      active_hours: hours,
    }
    expect(
      patchOf(vm, {
        ...draft,
        conc: { own: true, value: 37 },
        sessions: { own: true, value: 0 },
        level: 10,
        weight: { own: true, value: 10 },
        hours: { own: true, ...hours },
        rpm: { own: true, value: 50 },
      })
    ).toEqual(values)
    const manual: Vm = {
      ...vm,
      ...values,
      concurrency_override: true,
      max_sessions_override: true,
      schedule_level_mode: 'manual',
      weight_override: true,
    }
    expect(overrideCount(manual)).toBe(5)
    expect(patchOf(manual, draft)).toEqual({
      max_concurrency: null,
      max_sessions: null,
      schedule_level: null,
      weight: null,
      active_hours: null,
    })
  })

  it('shows Gemini scheduling limits and omits Claude-only fields in scheduling block and patch', () => {
    const slot: Vm = {
      ...docker,
      max_concurrency: 7,
      concurrency_override: false,
      max_sessions: 9,
      max_sessions_override: false,
      scheduling_inherited: {
        max_concurrency: 7,
        max_rpm: 0,
        max_sessions: 9,
        session_slots: null,
      },
      quota_policy: null,
      quota_inherited: null,
    }
    const qc = new QueryClient()
    const html = renderToStaticMarkup(
      <QueryClientProvider client={qc}>
        <VmSchedulingBlock vm={slot} />
      </QueryClientProvider>
    )
    expect(html).toContain('同时请求数')
    expect(html).toContain('活跃对话窗口上限')
    expect(html).not.toContain('会话占位上限')
    expect(html).not.toContain('主会话上限')
    expect(html).not.toContain('每个主会话的子代理上限')
    expect(html).not.toContain('开始预热')

    expect(overrideCount(slot)).toBe(0)
    const draft = draftOf(slot)
    expect(draft.conc).toEqual({ own: false, value: 7 })
    expect(draft.sessions).toEqual({ own: false, value: 9 })

    // Editing concurrency & sessions emits only Gemini-supported fields.
    const edited = patchOf(slot, {
      ...draft,
      conc: { own: true, value: 16 },
      sessions: { own: true, value: 0 },
      seats: { own: true, value: 5 },
      primary: { own: true, value: 5 },
      subagents: { own: true, value: 2 },
    })
    expect(edited).toEqual({ max_concurrency: 16, max_sessions: 0 })

    // Returning overrides to inherit emits explicit nulls.
    const overridden: Vm = {
      ...slot,
      max_concurrency: 16,
      concurrency_override: true,
      max_sessions: 0,
      max_sessions_override: true,
    }
    expect(overrideCount(overridden)).toBe(2)
    const cleared = patchOf(overridden, {
      ...draftOf(overridden),
      conc: { own: false, value: 16 },
      sessions: { own: false, value: 0 },
    })
    expect(cleared).toEqual({ max_concurrency: null, max_sessions: null })
  })
})
