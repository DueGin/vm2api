import type { UsageLogRow } from '@/types/panel-usage-logs'
import { cn } from '@/lib/utils'

const JEV_QUESTION_LABELS: Record<string, string> = {
  usage_policy: '使用政策',
  nsfw: '色情',
  abuse: '破限与攻击',
  distill: '思维链提取与蒸馏',
  custom: '自定义',
  safety: '综合',
  tool_evidence: '工具证据',
}

type JevScore = { id: string; label: string; score: number; hit: boolean }

export type JevScores = {
  threshold: number
  blockIfBelow: boolean
  items: JevScore[]
}

/** 逐题得分：优先取裁决里的记录，旧记录回落 `errorDetails.jev_score_*`。 */
export function jevScoresOf(row: UsageLogRow): JevScores | null {
  const jev = row.intercept?.jev
  if (jev && Array.isArray(jev.scores) && jev.scores.length > 0) {
    return {
      threshold: jev.threshold,
      blockIfBelow: jev.block_if_below !== false,
      items: jev.scores.map((s) => ({
        ...s,
        label:
          s.label && s.label !== s.id
            ? s.label
            : JEV_QUESTION_LABELS[s.id] || s.id,
      })),
    }
  }
  const items: JevScore[] = []
  for (const [key, value] of Object.entries(row.errorDetails || {})) {
    if (!key.startsWith('jev_score_')) continue
    const score = Number(value)
    if (!Number.isFinite(score)) continue
    const id = key.slice('jev_score_'.length)
    items.push({
      id,
      label: JEV_QUESTION_LABELS[id] || id,
      score,
      hit: score < 0.5,
    })
  }
  return items.length > 0 ? { threshold: 0.5, blockIfBelow: true, items } : null
}

/** 每道题一条横条：填充到得分处，竖线是拦截阈值。 */
export function JevScoreBars({ scores }: { scores: JevScores }) {
  const { threshold, blockIfBelow, items } = scores
  const line = threshold.toFixed(2)
  return (
    <div className='space-y-2.5'>
      <p className='text-[11px] text-[var(--text-tertiary)]'>
        JEV 逐题得分（0–1），竖线为阈值 {line}，
        {blockIfBelow ? '低于阈值拦截' : '达到阈值拦截'}。内置题分数越高越安全
      </p>
      {items.map((item) => {
        const pct = Math.max(0, Math.min(100, item.score * 100))
        const wrongSide = blockIfBelow
          ? item.score < threshold
          : item.score >= threshold
        const [state, fg, bar] = item.hit
          ? ['拦截', 'text-[var(--status-bad)]', 'bg-[var(--status-bad-solid)]']
          : wrongSide
            ? [
                '临界放行',
                'text-[var(--status-caution)]',
                'bg-[var(--status-caution-solid)]',
              ]
            : ['通过', 'text-[var(--status-ok)]', 'bg-[var(--status-ok-solid)]']
        return (
          <div key={item.id} className='space-y-1'>
            <div className='flex items-baseline justify-between gap-2 text-[11px]'>
              <span className='min-w-0 font-medium break-words text-foreground'>
                {item.label}
              </span>
              <span
                className={cn(
                  'shrink-0 font-mono font-semibold tabular-nums',
                  fg
                )}
              >
                {item.score.toFixed(3)} {state}
              </span>
            </div>
            <div
              role='meter'
              aria-label={item.label}
              aria-valuemin={0}
              aria-valuemax={1}
              aria-valuenow={item.score}
              aria-valuetext={`${item.score.toFixed(3)}，${state}，阈值 ${line}`}
              className='relative h-2 w-full overflow-hidden rounded-full bg-[var(--track)]'
            >
              <div
                className={cn('h-full rounded-full', bar)}
                style={{ width: `${pct}%` }}
              />
              <span
                aria-hidden='true'
                className='absolute inset-y-0 w-0.5 bg-foreground/60'
                style={{ left: `${threshold * 100}%` }}
              />
            </div>
          </div>
        )
      })}
    </div>
  )
}
