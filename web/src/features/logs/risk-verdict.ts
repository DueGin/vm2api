import type { UsageLogRow } from '@/types/panel-usage-logs'
import {
  formatBanReasonLabel,
  upstream400CategoryLabel,
} from '@/features/risk/upstream-400'

/** JEV 审核题目（`jev_score_<id>` / 拦截 keyword）的中文名。 */
export const JEV_QUESTION_LABELS: Record<string, string> = {
  usage_policy: '使用政策',
  nsfw: '色情',
  abuse: '破限与攻击',
  distill: '思维链提取与蒸馏',
  custom: '自定义',
  safety: '综合',
}

/**
 * 谁拦的这条请求：
 * - `upstream`：请求发到了官方上游，被官方拒绝；
 * - `gateway`：本系统自己的规则拦下，请求没有发往上游；
 * - `pass`：送审了但放行（卡片只因有审核分数而出现）。
 */
export type RiskDecider = 'upstream' | 'gateway' | 'pass'

export interface RiskVerdict {
  decider: RiskDecider
  /** 一句话结论。 */
  title: string
  /** 命中的规则或拒绝原因。 */
  rule: string | null
  /** 是否发往上游、起因。 */
  note: string | null
}

type VerdictRow = Pick<
  UsageLogRow,
  'via' | 'intercept' | 'errorCode' | 'errorMessage' | 'errorDetails'
> & { stopReason?: string | null }

const NOT_SENT = '本次请求被本系统直接拦下，没有发往上游。'
const GATE_KINDS = new Set(['session', 'device', 'exact', 'similar'])
const GATE_VIAS = new Set([
  'jev',
  'hard-regex',
  'distill-detect',
  'refusal-guard',
])
const UPSTREAM_BUCKETS = new Set([
  'policy',
  'policy_suspect',
  'third_party',
  'protocol',
  'auth_suspect',
])
// 与后端 refusal-guard.mjs 的 UNABLE_TO_RESPOND_RE / flagged_session 判定同口径。
const UNABLE_TO_RESPOND_RE =
  /\bunable\s+to\s+respond(?:\s+to\s+this\s+request)?\b|\bunable\s+to\s+responses?\b/i
const FLAGGED_SESSION_RE =
  /\b(?:flag(?:ged)?[\s_-]+(?:this\s+|the\s+)?session|session[\s_-]+(?:was\s+|has\s+been\s+)?flagged)\b/i

function gateway(rule: string, note: string = NOT_SENT): RiskVerdict {
  return { decider: 'gateway', title: '本系统拦截', rule, note }
}

/** 拒答原因的中文名，不带末尾的原始代码。 */
function banReasonText(reason: string) {
  const label = formatBanReasonLabel(reason)
  return label.endsWith(` (${reason})`)
    ? label.slice(0, -` (${reason})`.length)
    : label
}

/** 封禁的起因：上游拒绝过，还是本系统审核判过。 */
function banCause(reason: string) {
  if (!reason) return '触发过风控'
  if (reason.startsWith('upstream') || reason.startsWith('gemini')) {
    return `被官方上游拒绝过（${banReasonText(reason)}）`
  }
  if (reason === 'distill') return '被本系统判定为蒸馏'
  if (reason.startsWith('jev:')) {
    const id = reason.slice('jev:'.length)
    return `被本系统前置审核判定违规（${JEV_QUESTION_LABELS[id] || id}）`
  }
  return `触发过风控（${reason}）`
}

/** 上游拒答的具体类型：优先日志里记下的原因，老日志按报错文字回推。 */
function upstreamRefusalReason(row: VerdictRow, banReason: string) {
  if (banReason.startsWith('upstream')) return banReason
  const d = row.errorDetails || {}
  if (d.gemini_429_scope === 'gemini') {
    return d.gemini_429_refusal === true
      ? 'upstream:gemini_429_refusal'
      : 'upstream:gemini_429_session'
  }
  if (row.stopReason === 'refusal') return 'upstream:api_error_refusal'
  const text = String(row.errorMessage || '')
  if (FLAGGED_SESSION_RE.test(text)) return 'upstream:flagged_session'
  if (UNABLE_TO_RESPOND_RE.test(text)) return 'upstream:unable_to_respond'
  return 'upstream:usage_policy'
}

function gatewayRule(row: VerdictRow): RiskVerdict | null {
  const d = row.errorDetails || {}
  const str = (key: string) =>
    typeof d[key] === 'string' ? String(d[key]) : ''
  const banReason = str('ban_reason')
  const block = row.intercept?.kind === 'block' ? row.intercept : null
  const kind = GATE_KINDS.has(str('blocked_by'))
    ? str('blocked_by')
    : GATE_KINDS.has(str('reason'))
      ? str('reason')
      : block?.by === 'refusal' && GATE_KINDS.has(block.keyword || '')
        ? block.keyword || ''
        : ''
  if (kind === 'session') {
    return gateway(
      '会话封禁',
      `该会话此前${banCause(banReason)}，本系统已锁定此会话。${NOT_SENT}`
    )
  }
  if (kind === 'device') {
    return gateway(
      '设备封禁',
      `该设备此前${banCause(banReason)}，本系统已封禁此设备。${NOT_SENT}`
    )
  }
  if (kind === 'exact') {
    return gateway(
      '拒答缓存 · 完全一致',
      `提示词与此前被官方上游拒答的请求完全一致。${NOT_SENT}`
    )
  }
  if (kind === 'similar') {
    const score = Number(d.score)
    const pct = Number.isFinite(score) ? ` ${Math.round(score * 100)}%` : ''
    return gateway(
      `拒答缓存 · 相似${pct}`,
      `提示词与此前被官方上游拒答的请求高度相似。${NOT_SENT}`
    )
  }
  if (
    block?.by === 'distill' ||
    row.errorCode === 'distill_blocked' ||
    (!block && row.via === 'distill-detect')
  ) {
    return gateway(
      block?.keyword ? `蒸馏检测 · 命中「${block.keyword}」` : '蒸馏检测'
    )
  }
  if (block?.by === 'hard-regex') {
    if (block.rule === 'blocked_tool') {
      return gateway(`禁用工具 · ${block.keyword || '未知工具'}`)
    }
    if (block.rule === 'system_prompt_rewrite') {
      return gateway('禁止改写系统提示词')
    }
    return gateway(
      block.keyword ? `硬规则 · 命中「${block.keyword}」` : '硬规则'
    )
  }
  if (block?.by === 'jev') {
    if (block.keyword === 'unavailable') {
      return gateway('前置审核 · 审核服务不可用，按失败拦截')
    }
    const label = JEV_QUESTION_LABELS[block.keyword || '']
    return gateway(`前置审核 · ${label || block.keyword || '判定违规'}`)
  }
  if (block) {
    return gateway(
      [block.by, block.keyword].filter(Boolean).join(' · ') || '拦截规则'
    )
  }
  return null
}

export function riskVerdict(row: VerdictRow): RiskVerdict {
  const explicit = gatewayRule(row)
  if (explicit) return explicit

  const d = row.errorDetails || {}
  const str = (key: string) =>
    typeof d[key] === 'string' ? String(d[key]) : ''
  const bucket = str('risk_bucket')
  const u400 = str('upstream_400_category')
  const gateMiss = d.gate_miss === true
  if (
    str('blocked_by') === 'upstream' ||
    gateMiss ||
    UPSTREAM_BUCKETS.has(bucket) ||
    u400
  ) {
    let rule: string
    if (u400 && u400 !== 'policy_refusal') {
      rule = `上游 400 · ${upstream400CategoryLabel(u400)}`
    } else if (bucket === 'third_party') {
      rule = '第三方客户端被拒（按额外用量计费）'
    } else if (bucket === 'auth_suspect') {
      rule = '账号鉴权失败（401/403）'
    } else if (bucket === 'protocol') {
      rule = '请求参数不合规'
    } else {
      rule = banReasonText(upstreamRefusalReason(row, str('ban_reason')))
    }
    const note = gateMiss
      ? '本系统前置审核已放行，请求发往官方上游后被拒绝。'
      : '请求已发往官方上游，由官方上游拒绝。'
    return {
      decider: 'upstream',
      title: '官方上游拒绝',
      rule,
      note:
        bucket === 'policy_suspect'
          ? `${note}前置审核各项得分都很高，疑似上游误拒。`
          : note,
    }
  }

  if (row.via && GATE_VIAS.has(row.via)) {
    return gateway('风控规则')
  }
  return { decider: 'pass', title: '已放行', rule: null, note: null }
}
