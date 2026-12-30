import type { ScheduleState, Vm, VmProxySnap } from '@/types/panel-vm'
import {
  geminiAccountErrorText,
  geminiAccountStatus,
  geminiHostBlocker,
  isGeminiAuxTabModel,
  isGeminiQuotaUnprobeable,
} from '@/lib/gemini-account-status'
import { isDockerGeminiVm } from '@/lib/vm-kind'
import type {
  GeminiEnvironment,
  GeminiInventory,
} from '@/features/import/gemini-environments'
import { geminiPayloadIssue } from '@/features/import/gemini-operations'

type GeminiAccount = NonNullable<GeminiEnvironment['account']>

/** 宿主机 `vm.gemini` 与 Docker `vm.open_agy` 共用的只读配额视图（不混淆宿主机/Docker 判别）。 */
export type GeminiQuotaEnv = {
  auth_method: 'oauth' | 'api_key'
  models: string[]
  models_discovered?: boolean
  quota_status?: GeminiEnvironment['quota_status']
  computer_profile?: GeminiEnvironment['computer_profile']
  last_business_success?: GeminiEnvironment['last_business_success']
  account?: {
    email?: string | null
    principal_email?: string | null
    project_id?: string | null
    plan?: string | null
    plan_id?: string | null
    credits?: GeminiAccount['credits']
    model_catalog?: GeminiAccount['model_catalog']
    quotas?: GeminiAccount['quotas']
    quota_groups?: GeminiAccount['quota_groups']
    usage_groups?: GeminiAccount['usage_groups']
    usage_source?: string | null
    usage_probed_at?: string | null
    usage_probe_error?: {
      code?: string | null
      message?: string | null
      at?: string | null
    } | null
  } | null
}

/** 统一提取宿主机或 Docker Gemini 槽位的配额数据源，保持 `vm.gemini` 仅归宿主机环境使用。 */
export function geminiQuotaEnvOf(
  vm: Vm | null | undefined
): GeminiQuotaEnv | null {
  if (!vm) return null
  if (vm.gemini) return vm.gemini
  if (!isDockerGeminiVm(vm) || !vm.open_agy) return null
  const info = vm.open_agy
  return {
    auth_method: info.auth_method ?? 'oauth',
    models: Array.isArray(info.models) ? info.models : [],
    models_discovered: info.models_discovered,
    quota_status: info.quota_status ?? undefined,
    account: {
      email: info.email,
      principal_email: info.principal_email,
      project_id: info.project_id,
      plan: info.plan,
      plan_id: info.plan_id ?? null,
      credits: info.credits ?? undefined,
      model_catalog: info.model_catalog ?? undefined,
      quotas: info.quotas ?? undefined,
      quota_groups: info.quota_groups ?? undefined,
      usage_groups: info.usage_groups ?? undefined,
      usage_source: info.usage_source ?? null,
      usage_probed_at: info.usage_probed_at ?? null,
      usage_probe_error: info.usage_probe_error ?? null,
    },
  }
}

function isValidFraction(value: unknown): value is number {
  return (
    typeof value === 'number' &&
    Number.isFinite(value) &&
    value >= 0 &&
    value <= 1
  )
}

type GeminiWindowPick = {
  utilization: number | null
  resetAt: string | null
}

function parseResetMs(resetAt: string | null | undefined): number {
  if (!resetAt) return NaN
  const ms = Date.parse(resetAt)
  // Protobuf zero timestamps (`1970-01-01T00:00:00Z`) mean window not started, not expired.
  return Number.isFinite(ms) && ms > 0 ? ms : NaN
}

function pickTightestWindow(
  entries: ReadonlyArray<{
    remaining_fraction: number | null
    reset_at?: string | null
  }>,
  now: number
): GeminiWindowPick {
  // Reset windows no longer describe current capacity. Missing or zero-epoch reset
  // times retain their existing meaning, matching the scheduler's quota admission.
  const currentEntries = entries.filter((entry) => {
    const reset = parseResetMs(entry.reset_at)
    return !Number.isFinite(reset) || reset > now
  })
  let minRemaining: number | null = null
  let resetAt: string | null = null
  for (const entry of currentEntries) {
    if (!isValidFraction(entry.remaining_fraction)) continue
    const entryReset = Number.isFinite(parseResetMs(entry.reset_at))
      ? (entry.reset_at ?? null)
      : null
    if (minRemaining == null || entry.remaining_fraction < minRemaining) {
      minRemaining = entry.remaining_fraction
      resetAt = entryReset
    } else if (
      entry.remaining_fraction === minRemaining &&
      !resetAt &&
      entryReset
    ) {
      resetAt = entryReset
    }
  }
  if (minRemaining == null) {
    const fallbackReset =
      currentEntries.find((entry) =>
        Number.isFinite(parseResetMs(entry.reset_at))
      )?.reset_at ?? null
    return { utilization: null, resetAt: fallbackReset }
  }
  return {
    utilization: Math.max(0, Math.min(1, 1 - minRemaining)),
    resetAt,
  }
}

const LONG_HORIZON_WINDOW_MS = 6 * 60 * 60 * 1000

const DEDICATED_3P_RE =
  /(?:^|[^a-z0-9])(?:3p|third[ _-]party|anthropic|openai|claude|gpt)(?:[^a-z0-9]|$)/i
const DEDICATED_ANY_RE =
  /(?:^|[^a-z0-9])(?:3p|third[ _-]party|anthropic|openai|claude|gpt|argon)(?:[^a-z0-9]|$)/i

export type GeminiQuotaBucketKind = 'gemini' | 'claude' | 'other'

export type GeminiGroupWindowPick = GeminiWindowPick & {
  /** 该周期窗口原本有重置时间且已过期，等待重新探测。 */
  expired: boolean
}

export type GeminiSplitQuotaGroup = {
  key: string
  kind: GeminiQuotaBucketKind
  /** 简洁展示名：Gemini / Claude / 其他专用分组原名（如 Gemini Argon）。 */
  label: string
  /** 上游原始分组名（如 Gemini Models / Claude and GPT models）。 */
  rawName: string
  fiveHour: GeminiGroupWindowPick
  weekly: GeminiGroupWindowPick
}

function pickGroupPeriodWindow(
  entries: ReadonlyArray<{
    remaining_fraction: number | null
    reset_at?: string | null
  }>,
  now: number
): GeminiGroupWindowPick {
  if (!entries.length) {
    return { utilization: null, resetAt: null, expired: false }
  }
  const picked = pickTightestWindow(entries, now)
  if (picked.utilization != null || picked.resetAt != null) {
    return { ...picked, expired: false }
  }
  const hadExpired = entries.some((entry) => {
    const reset = parseResetMs(entry.reset_at)
    return (
      Number.isFinite(reset) &&
      reset <= now &&
      isValidFraction(entry.remaining_fraction)
    )
  })
  return { utilization: null, resetAt: null, expired: hadExpired }
}

function classifyQuotaGroupKind(group: {
  name: string
  windows: ReadonlyArray<{ id: string; period: '5h' | 'weekly' }>
}): GeminiQuotaBucketKind {
  const ids = group.windows.map((w) => w.id)
  if (ids.some((id) => id === 'gemini-5h' || id === 'gemini-weekly')) {
    return 'gemini'
  }
  if (
    ids.some((id) => DEDICATED_3P_RE.test(id)) ||
    DEDICATED_3P_RE.test(group.name)
  ) {
    return 'claude'
  }
  if (
    !DEDICATED_ANY_RE.test(group.name) &&
    !ids.some((id) => DEDICATED_ANY_RE.test(id))
  ) {
    return 'gemini'
  }
  return 'other'
}

/**
 * 按独立额度组拆分 Google / Antigravity 的 5H 与 7D 窗口（固定顺序：Gemini → Claude → 其他专用组）。
 * 列表 5H/7D 列、抽屉、详情概览、简卡与移动端共用这一份真源，避免只展示 Gemini 而丢掉 Claude 5H/7D。
 */
export function geminiSplitQuotaWindows(
  environment: GeminiQuotaEnv,
  now: number = Date.now()
): GeminiSplitQuotaGroup[] {
  if (
    environment.auth_method !== 'oauth' ||
    environment.quota_status?.snapshot_state === 'unknown' ||
    isGeminiQuotaUnprobeable(environment)
  ) {
    return []
  }

  const rawGroups = environment.account?.quota_groups ?? []
  if (rawGroups.length > 0) {
    const merged = new Map<
      string,
      {
        kind: GeminiQuotaBucketKind
        label: string
        rawName: string
        fiveHourEntries: Array<{
          id: string
          remaining_fraction: number | null
          reset_at?: string | null
        }>
        weeklyEntries: Array<{
          id: string
          remaining_fraction: number | null
          reset_at?: string | null
        }>
      }
    >()
    for (const group of rawGroups) {
      if (!group.windows?.length) continue
      const kind = classifyQuotaGroupKind(group)
      const key =
        kind === 'gemini'
          ? 'gemini'
          : kind === 'claude'
            ? 'claude'
            : `other:${group.name.trim().toLowerCase()}`
      const label =
        kind === 'gemini'
          ? 'Gemini'
          : kind === 'claude'
            ? 'Claude'
            : group.name.trim() || '其他'
      let bucket = merged.get(key)
      if (!bucket) {
        bucket = {
          kind,
          label,
          rawName: group.name.trim() || label,
          fiveHourEntries: [],
          weeklyEntries: [],
        }
        merged.set(key, bucket)
      }
      for (const win of group.windows) {
        if (win.period === '5h') bucket.fiveHourEntries.push(win)
        else if (win.period === 'weekly') bucket.weeklyEntries.push(win)
      }
    }

    const pickPeriod = (
      entries: Array<{
        id: string
        remaining_fraction: number | null
        reset_at?: string | null
      }>,
      canonicalId: string | null
    ): GeminiGroupWindowPick => {
      if (canonicalId) {
        const preferred = entries.find((entry) => entry.id === canonicalId)
        if (preferred) {
          const picked = pickGroupPeriodWindow([preferred], now)
          if (picked.utilization != null || picked.expired) return picked
        }
      }
      return pickGroupPeriodWindow(entries, now)
    }

    const rank: Record<GeminiQuotaBucketKind, number> = {
      gemini: 0,
      claude: 1,
      other: 2,
    }
    return Array.from(merged.entries())
      .map(([key, bucket]) => {
        const canonicalPrefix =
          bucket.kind === 'gemini'
            ? 'gemini'
            : bucket.kind === 'claude'
              ? '3p'
              : null
        return {
          key,
          kind: bucket.kind,
          label: bucket.label,
          rawName: bucket.rawName,
          fiveHour: pickPeriod(
            bucket.fiveHourEntries,
            canonicalPrefix ? `${canonicalPrefix}-5h` : null
          ),
          weekly: pickPeriod(
            bucket.weeklyEntries,
            canonicalPrefix ? `${canonicalPrefix}-weekly` : null
          ),
        }
      })
      .sort((a, b) => rank[a.kind] - rank[b.kind])
  }

  // 旧版宿主无 quota_groups 时，从按模型 quotas 拆分 Gemini 与 Claude（3P）两组
  const account = environment.account
  const quotas = (account?.quotas ?? []).filter(
    (q) => !isGeminiAuxTabModel(q.model)
  )
  if (!quotas.length) return []

  const geminiEntries: typeof quotas = []
  const claudeEntries: typeof quotas = []
  for (const quota of quotas) {
    const entry = account?.model_catalog?.find((m) => m.id === quota.model)
    if (entry?.quota_group === '3p' || entry?.provider === 'anthropic') {
      claudeEntries.push(quota)
    } else if (entry?.quota_group === 'gemini') {
      geminiEntries.push(quota)
    } else if (DEDICATED_3P_RE.test(quota.model)) {
      claudeEntries.push(quota)
    } else if (!DEDICATED_ANY_RE.test(quota.model)) {
      geminiEntries.push(quota)
    }
  }

  const fromQuotas = (
    key: 'gemini' | 'claude',
    label: string,
    list: typeof quotas
  ): GeminiSplitQuotaGroup | null => {
    if (!list.length) return null
    const fiveHour = pickGroupPeriodWindow(list, now)
    const weekly = pickGroupPeriodWindow(
      list.filter((entry) => {
        const reset = parseResetMs(entry.reset_at)
        return Number.isFinite(reset) && reset - now > LONG_HORIZON_WINDOW_MS
      }),
      now
    )
    if (
      fiveHour.utilization == null &&
      weekly.utilization == null &&
      !fiveHour.expired &&
      !weekly.expired
    ) {
      return null
    }
    return {
      key,
      kind: key,
      label,
      rawName: label,
      fiveHour,
      weekly,
    }
  }

  return [
    fromQuotas('gemini', 'Gemini', geminiEntries),
    fromQuotas('claude', 'Claude', claudeEntries),
  ].filter((g): g is GeminiSplitQuotaGroup => g !== null)
}

export function geminiSplitQuotaForVm(
  vm: Vm | null | undefined,
  now: number = Date.now()
): GeminiSplitQuotaGroup[] {
  if (!vm || !vm.has_token) return []
  const env = geminiQuotaEnvOf(vm)
  if (!env) return []
  return geminiSplitQuotaWindows(env, now)
}

export function geminiQuotaWindows(
  environment: GeminiQuotaEnv,
  now: number = Date.now()
): {
  fiveHour: GeminiWindowPick
  weekly: GeminiWindowPick
} {
  // Hide numeric readings when no OAuth subscription exists or the snapshot
  // was explicitly marked unknown. Stale snapshots retain their last valid
  // non-expired window readings while surfacing stale copy via
  // `geminiQuotaLabel` so cards never falsely collapse to "从未探测".
  if (
    environment.auth_method !== 'oauth' ||
    environment.quota_status?.snapshot_state === 'unknown' ||
    isGeminiQuotaUnprobeable(environment)
  ) {
    return {
      fiveHour: { utilization: null, resetAt: null },
      weekly: { utilization: null, resetAt: null },
    }
  }
  const groups = environment.account?.quota_groups ?? []
  // /usage normalizes the period, but hosts can supply different bucket IDs.
  // Prefer a usable canonical bucket; keep aliases from the shared group.
  const dedicated =
    /(?:^|[^a-z0-9])(?:3p|third[ _-]party|anthropic|openai|claude|gpt|argon)(?:[^a-z0-9]|$)/i
  const shared = groups.flatMap((group) =>
    group.windows.filter(
      (window) =>
        window.id === `gemini-${window.period}` ||
        (!dedicated.test(group.name) && !dedicated.test(window.id))
    )
  )
  const groupWindow = (period: '5h' | 'weekly') => {
    const entries = shared.filter((window) => window.period === period)
    if (!entries.length) return null
    const preferred = entries.find((window) => window.id === `gemini-${period}`)
    if (preferred) {
      const reading = pickTightestWindow([preferred], now)
      if (reading.utilization != null) return reading
    }
    return pickTightestWindow(entries, now)
  }
  const fiveHour = groupWindow('5h')
  const weekly = groupWindow('weekly')
  if (fiveHour && weekly) return { fiveHour, weekly }

  // Older hosts only send per-model quotas. A partial group snapshot can
  // fill a missing period from a shared Gemini model, never from a 3P model.
  const account = environment.account
  const quotas = (account?.quotas ?? []).filter((quota) => {
    if (isGeminiAuxTabModel(quota.model)) return false
    if (!groups.length) return true
    if (!shared.length) return false
    const model = account?.model_catalog?.find(
      (entry) => entry.id === quota.model
    )
    if (model) return model.quota_group === 'gemini'
    return /^gemini-/i.test(quota.model) && !dedicated.test(quota.model)
  })
  return {
    fiveHour: fiveHour ?? pickTightestWindow(quotas, now),
    weekly:
      weekly ??
      pickTightestWindow(
        quotas.filter((entry) => {
          const reset = parseResetMs(entry.reset_at)
          return Number.isFinite(reset) && reset - now > LONG_HORIZON_WINDOW_MS
        }),
        now
      ),
  }
}

export function buildProxyMap(
  proxies?: readonly VmProxySnap[]
): ReadonlyMap<string, VmProxySnap> {
  const map = new Map<string, VmProxySnap>()
  if (!proxies) return map
  for (const proxy of proxies) {
    if (proxy.id) map.set(proxy.id, proxy)
  }
  return map
}

/**
 * 轻量时间边界状态值：仅统计 `restriction.until` 与配额窗口 `reset_at` 在 `now` 时已跨过的边界数。
 * 未跨边界时返回值恒定，列表缓存可安全复用原 `Vm` 引用；一旦跨过到期/重置边界即触发单条重算。
 */
export function geminiSlotExpiryEpoch(
  environment: GeminiEnvironment,
  now: number
): number {
  let epoch = 0
  const until = environment.restriction?.until
  if (typeof until === 'number' && Number.isFinite(until) && until <= now) {
    epoch += 1
  }
  const groups = environment.account?.quota_groups
  if (groups) {
    for (const group of groups) {
      for (const window of group.windows) {
        const reset = parseResetMs(window.reset_at)
        if (Number.isFinite(reset) && reset <= now) epoch += 2
      }
    }
  }
  const quotas = environment.account?.quotas
  if (quotas) {
    for (const quota of quotas) {
      const reset = parseResetMs(quota.reset_at)
      if (!Number.isFinite(reset)) continue
      if (reset <= now) epoch += 4
      else if (reset - now <= LONG_HORIZON_WINDOW_MS) epoch += 8
    }
  }
  return epoch
}

/** 是否存在尚未到期的 restriction 或配额 reset_at（用于按需启用共享 60s 刷新时钟）。 */
export function hasGeminiPendingExpiry(
  environments?: readonly GeminiEnvironment[]
): boolean {
  if (!environments?.length) return false
  for (const env of environments) {
    if (
      typeof env.restriction?.until === 'number' &&
      Number.isFinite(env.restriction.until)
    ) {
      return true
    }
    if (
      env.account?.quota_groups?.some((g) =>
        g.windows.some((w) => Number.isFinite(parseResetMs(w.reset_at)))
      )
    ) {
      return true
    }
    if (
      env.account?.quotas?.some((q) =>
        Number.isFinite(parseResetMs(q.reset_at))
      )
    ) {
      return true
    }
  }
  return false
}

export function geminiSlot(
  environment: GeminiEnvironment,
  inventory?: GeminiInventory,
  proxies?: VmProxySnap[] | ReadonlyMap<string, VmProxySnap>,
  now: number = Date.now()
): Vm {
  const { auth_state: auth, account, usage, proxy_id: proxyId } = environment
  let proxy: VmProxySnap | undefined
  if (proxyId) {
    const poolRow = Array.isArray(proxies)
      ? proxies.find((p) => p.id === proxyId)
      : proxies?.get(proxyId)
    proxy = poolRow ?? environment.proxy_view ?? { id: proxyId }
  }
  const quota = geminiQuotaWindows(environment, now)
  const hostBlocker = geminiHostBlocker(
    environment,
    inventory,
    geminiPayloadIssue(inventory)
  )
  const status = geminiAccountStatus(environment, hostBlocker)
  const schedulable = environment.schedulable === true
  const restriction = environment.restriction
  const circuit = environment.circuit
  const persistedUnsched = environment.unschedulable
  const accountError = geminiAccountErrorText(account)
  const scheduleState: ScheduleState =
    environment.schedule_state ?? 'unschedulable'
  const restrictReasons = environment.restrict_reasons ?? []
  const unavailableReasons = environment.unavailable_reasons ?? []
  const unschedulableReason = environment.unschedulable_reason
  const unschedulableText = status.blocker
  const unschedulableDetail = environment.unschedulable_detail
  const configuredMax =
    typeof environment.max_concurrency === 'number' &&
    Number.isFinite(environment.max_concurrency) &&
    environment.max_concurrency > 0
      ? environment.max_concurrency
      : null
  const seatsMax =
    typeof environment.effective_max_concurrency === 'number' &&
    Number.isFinite(environment.effective_max_concurrency) &&
    environment.effective_max_concurrency > 0
      ? environment.effective_max_concurrency
      : configuredMax
  const activeSlots =
    typeof environment.inflight === 'number' &&
    Number.isSafeInteger(environment.inflight) &&
    environment.inflight >= 0
      ? environment.inflight
      : typeof environment.active_slots === 'number' &&
          Number.isSafeInteger(environment.active_slots) &&
          environment.active_slots >= 0
        ? environment.active_slots
        : null
  const hostIsOpenAgy =
    environment.kernel_backend === 'open_agy' ||
    inventory?.kernel_backend === 'open_agy' ||
    inventory?.payload_mode === 'open_agy'
  const geminiRecord = hostIsOpenAgy
    ? { ...environment, kernel_backend: 'open_agy' }
    : environment
  return {
    id: environment.id,
    slot_code: environment.slot_code ?? null,
    slot_seq: environment.slot_seq ?? null,
    name: environment.name,
    gemini: geminiRecord,
    runtime_type: 'host',
    status: environment.runtime_ready ? 'running' : 'stopped',
    owner_user_id: environment.owner_user_id ?? null,
    supplier: environment.supplier ?? null,
    supplier_id:
      environment.supplier_id ?? environment.supplier?.supplier_id ?? null,
    supplier_name:
      environment.supplier_name ?? environment.supplier?.supplier_name ?? null,
    ...(environment.subscription_expires_at
      ? {
          subscription_expires_at: environment.subscription_expires_at,
          subscription_expires_source:
            environment.subscription_expires_source ?? 'manual',
        }
      : {}),
    origin: environment.owner_user_id ? 'admin_assigned' : 'platform',
    main_pool: 'google',
    availability_state: status.availability,
    restricted: status.restricted,
    restrict_reasons: restrictReasons,
    unavailable_reasons: unavailableReasons,
    weight:
      typeof environment.weight === 'number' &&
      Number.isInteger(environment.weight) &&
      environment.weight >= 1 &&
      environment.weight <= 100
        ? environment.weight
        : 10,
    schedulable,
    schedule_state: scheduleState,
    schedule_level:
      typeof environment.schedule_level === 'number' &&
      Number.isInteger(environment.schedule_level) &&
      environment.schedule_level >= 1 &&
      environment.schedule_level <= 10
        ? environment.schedule_level
        : 5,
    schedule_level_mode:
      environment.schedule_level_mode === 'manual' ? 'manual' : 'auto',
    ...(restriction
      ? {
          restriction_reason: restriction.reason,
          restriction_text: restriction.text,
          restriction_until: restriction.until,
          ...(restriction.until
            ? {
                cooldown_until: restriction.until,
                cooldown_reason: restriction.text,
              }
            : {}),
        }
      : status.restricted && status.restrictReason
        ? {
            restriction_reason: restrictReasons[0] ?? 'quota_gate_reached',
            restriction_text: status.restrictReason,
          }
        : {}),
    ...(circuit ? { circuit } : {}),
    email:
      environment.email ||
      account?.email ||
      account?.principal_email ||
      environment.computer_profile?.account?.principal_email ||
      environment.credential_lifecycle?.email ||
      undefined,
    expires_at: account?.expires_at || undefined,
    ...(environment.lifetime_usage
      ? { lifetime_usage: environment.lifetime_usage }
      : {}),
    ...(environment.credential_lifecycle !== undefined
      ? { credential_lifecycle: environment.credential_lifecycle }
      : {}),
    ...(environment.credential_aggregate !== undefined
      ? { credential_aggregate: environment.credential_aggregate }
      : {}),
    ...(environment.credential_history !== undefined
      ? { credential_history: environment.credential_history }
      : {}),
    ...(environment.auto_stop !== undefined
      ? { auto_stop: environment.auto_stop }
      : {}),
    proxy,
    ...(environment.plan_hidden === true ? { plan_hidden: true } : {}),
    proxy_id: proxyId ?? undefined,
    proxy_configured: !!proxyId,
    credential_mode: environment.auth_method === 'oauth' ? 'oauth' : 'apikey',
    has_token: auth === 'authorized' || (auth === 'disabled' && !!account),
    utilization_5h: quota.fiveHour.utilization,
    reset_5h: quota.fiveHour.resetAt || undefined,
    utilization_7d: quota.weekly.utilization,
    reset_7d: quota.weekly.resetAt || undefined,
    ...(seatsMax != null
      ? {
          seats_used: activeSlots,
          seats_max: seatsMax,
          max_concurrency: seatsMax,
        }
      : {}),
    ...(activeSlots != null ? { inflight: activeSlots } : {}),
    ...(typeof environment.queue_depth === 'number' &&
    Number.isFinite(environment.queue_depth)
      ? { queue_depth: environment.queue_depth }
      : {}),
    ...(typeof environment.rpm === 'number' && Number.isFinite(environment.rpm)
      ? { rpm: environment.rpm }
      : {}),
    ...(typeof environment.active_sessions === 'number' &&
    Number.isFinite(environment.active_sessions)
      ? { session_active: environment.active_sessions }
      : {}),
    ...(usage
      ? {
          today_cost: usage.today_cost,
          today_requests: usage.today_requests,
          today_tokens: usage.today_tokens,
          today_input_tokens: usage.today_input_tokens,
          today_output_tokens: usage.today_output_tokens,
          today_cache_read_tokens: usage.today_cache_read_tokens,
          today_cache_creation_tokens: usage.today_cache_creation_tokens,
          cache_hit_rate: usage.cache_hit_rate,
          window_5h_cost: usage.window_5h_cost,
          window_5h_requests: usage.window_5h_requests,
          window_5h_tokens: usage.window_5h_tokens,
          window_7d_cost: usage.window_7d_cost,
          window_7d_requests: usage.window_7d_requests,
          window_7d_success: usage.window_7d_success,
          window_7d_errors: usage.window_7d_errors,
          window_7d_tokens: usage.window_7d_tokens,
          ...(usage.requests != null ? { requests: usage.requests } : {}),
          total_cost: usage.total_cost,
          total_tokens: usage.total_tokens,
          health_24h: usage.health_24h,
        }
      : {}),
    ...(unschedulableReason
      ? { unschedulable_reason: unschedulableReason }
      : {}),
    unschedulable_text: unschedulableText,
    ...(environment.health_mode !== undefined
      ? { health_mode: environment.health_mode }
      : {}),
    ...(environment.health_verdict !== undefined
      ? { health_verdict: environment.health_verdict }
      : {}),
    ...(Array.isArray(environment.model_cooldowns)
      ? { model_cooldowns: environment.model_cooldowns }
      : {}),
    ...(unschedulableDetail
      ? {
          unschedulable_detail: {
            message: unschedulableDetail,
            ...(persistedUnsched?.upstream_status
              ? { upstream_status: persistedUnsched.upstream_status }
              : {}),
            ...(persistedUnsched?.error_code
              ? { error_code: persistedUnsched.error_code }
              : {}),
          },
        }
      : {}),
    ...(account?.checked_at
      ? {
          last_probe: {
            at: account.checked_at,
            ok: account.state === 'ok' || account.state === 'partial',
            source:
              account.usage_source === 'agy_usage'
                ? 'agy_usage'
                : 'gemini_account_check',
            ...(account.error_code ? { code: account.error_code } : {}),
            ...(accountError ? { error: accountError } : {}),
            ...(typeof account.http_status === 'number'
              ? { status: account.http_status }
              : {}),
          },
        }
      : {}),
  }
}
