import type { SchedulerPool } from '@/types/panel-pools'
import {
  SYSTEM_PROMPT_MODE_LABELS,
  isPromptLockedProvider,
} from '@/features/pools/pool-rules'

export type NewSlotPlatform = 'anthropic' | 'openai'

/** 和后端 `planNewVmPoolJoin` 同口径：Claude → anthropic / mixed，Codex → openai / mixed。 */
const POOL_SCOPES: Record<NewSlotPlatform, readonly string[]> = {
  anthropic: ['anthropic', 'mixed'],
  openai: ['openai', 'mixed'],
}

/** 新槽位能加入的分组池，保持列表原顺序。 */
export function poolsForNewSlot(
  pools: readonly SchedulerPool[],
  platform: NewSlotPlatform
): SchedulerPool[] {
  return pools.filter((p) => POOL_SCOPES[platform].includes(p.provider_scope))
}

export type NewSlotPoolCheck = {
  blocked: string | null
  warning: string | null
}

const OK: NewSlotPoolCheck = { blocked: null, warning: null }

/**
 * 只看本次勾选的池之间的跨池规则（新槽位还不在任何池里）：
 * - 勾了独占池就不能再勾别的池；
 * - cli-node 槽位不能同时进不同 System Prompt 模式的启用池；CRAG 允许，只提示风控。
 * 池里遗留的旧成员行等情况由后端兜底校验。
 */
export function checkNewSlotPools(
  selected: readonly SchedulerPool[],
  slot: { platform: NewSlotPlatform; crag: boolean }
): NewSlotPoolCheck {
  if (selected.length < 2) return OK
  const exclusive = selected.find((p) => p.exclusive_members)
  if (exclusive) {
    return {
      blocked: `「${exclusive.name}」开启了成员独占，不能和其他分组池同时勾选`,
      warning: null,
    }
  }
  if (slot.platform !== 'anthropic') return OK
  const prompted = selected.filter(
    (p) => p.enabled && !isPromptLockedProvider(p.provider_scope)
  )
  if (new Set(prompted.map((p) => p.system_prompt_mode)).size < 2) return OK
  const summary = prompted
    .map(
      (p) =>
        `${p.name}（${SYSTEM_PROMPT_MODE_LABELS[p.system_prompt_mode] || p.system_prompt_mode}）`
    )
    .join('、')
  return slot.crag
    ? {
        blocked: null,
        warning: `CRAG 槽位会同时属于不同 System Prompt 模式的池：${summary}。允许，但有风控风险。`,
      }
    : {
        blocked: `cli-node 槽位不能同时加入不同 System Prompt 模式的启用池：${summary}`,
        warning: null,
      }
}
