import { useState } from 'react'
import type { UsageLogRow } from '@/types/panel-usage-logs'
import { Check, ChevronDown, ChevronUp, Copy } from 'lucide-react'
import { toast } from 'sonner'
import { cn } from '@/lib/utils'
import { Button } from '@/components/ui/button'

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

export type JevSentInput = {
  text: string
  chars: number
  truncated: boolean
}

/** 逐题得分：优先取裁决里的记录，旧记录回落 `errorDetails.jev_score_*`。 */
export function jevScoresOf(row: UsageLogRow): JevScores | null {
  const jev = row.intercept?.jev
  if (
    jev &&
    typeof jev.threshold === 'number' &&
    Array.isArray(jev.scores) &&
    jev.scores.length > 0
  ) {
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

/** 被 JEV 拦截时实际发往 JEV 的正文（`intercept.jev.input`）。放行或旧记录返回 null。 */
export function jevInputOf(row: UsageLogRow): JevSentInput | null {
  const intercept = row.intercept
  if (!intercept || intercept.kind !== 'block' || intercept.by !== 'jev') {
    return null
  }
  const text = intercept.jev?.input
  if (typeof text !== 'string' || text.length === 0) return null
  const reportedChars = intercept.jev?.input_chars
  const chars =
    typeof reportedChars === 'number' && Number.isFinite(reportedChars)
      ? reportedChars
      : Array.from(text).length
  return {
    text,
    chars,
    truncated: intercept.jev?.input_truncated === true,
  }
}

/** 每道题一张小卡片 flex 平铺：柔和色条填充到得分处，上下出头的高对比竖线标出拦截阈值。 */
export function JevScoreBars({ scores }: { scores: JevScores }) {
  const { threshold, blockIfBelow, items } = scores
  const line = threshold.toFixed(2)
  return (
    <div className='space-y-2'>
      <p className='text-[11px] text-[var(--text-tertiary)]'>
        JEV 逐题得分（0–1），竖线为阈值 {line}，
        {blockIfBelow ? '低于阈值拦截' : '达到阈值拦截'}。内置题分数越高越安全
      </p>
      <div className='flex flex-wrap gap-2'>
        {items.map((item) => {
          const pct = Math.max(0, Math.min(100, item.score * 100))
          const wrongSide = blockIfBelow
            ? item.score < threshold
            : item.score >= threshold
          const [state, fg, bar, cardTone] = item.hit
            ? [
                '拦截',
                'text-[var(--status-bad)]',
                'bg-[var(--status-bad-solid)]/75',
                'border-[var(--status-bad)]/35 bg-[var(--status-bad-bg)]/40',
              ]
            : wrongSide
              ? [
                  '临界放行',
                  'text-[var(--status-caution)]',
                  'bg-[var(--caution-2)]',
                  'border-[var(--status-caution)]/30 bg-[var(--status-caution-bg)]/35',
                ]
              : [
                  '通过',
                  'text-[var(--status-ok)]',
                  'bg-[var(--ok-2)]',
                  'border-[var(--hairline)] bg-muted/20',
                ]
          return (
            <div
              key={item.id}
              className={cn(
                'min-w-[180px] flex-1 basis-[210px] space-y-1.5 rounded-md border px-2.5 py-2 sm:max-w-[320px]',
                cardTone
              )}
            >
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
              <div className='py-1'>
                <div
                  role='meter'
                  aria-label={item.label}
                  aria-valuemin={0}
                  aria-valuemax={1}
                  aria-valuenow={item.score}
                  aria-valuetext={`${item.score.toFixed(3)}，${state}，阈值 ${line}`}
                  className='relative h-1.5 w-full rounded-full bg-[var(--track)]'
                >
                  <div className='h-full w-full overflow-hidden rounded-full'>
                    <div
                      className={cn('h-full rounded-full', bar)}
                      style={{ width: `${pct}%` }}
                    />
                  </div>
                  <span
                    aria-hidden='true'
                    className='pointer-events-none absolute -inset-y-1 w-0.5 -translate-x-1/2 rounded-full bg-foreground shadow-[0_0_0_1px_var(--card)]'
                    style={{ left: `${threshold * 100}%` }}
                  />
                </div>
              </div>
            </div>
          )
        })}
      </div>
    </div>
  )
}

/** 展示被 JEV 拦截时实际发往 JEV 审核的正文，便于人工复核是否存在误判。 */
export function JevSentBody({ input }: { input: JevSentInput }) {
  const [expanded, setExpanded] = useState(false)
  const [copied, setCopied] = useState(false)
  const shownChars = Array.from(input.text).length
  const expandable = shownChars > 400 || input.text.split('\n').length > 8

  async function handleCopy() {
    try {
      await navigator.clipboard.writeText(input.text)
      setCopied(true)
      setTimeout(() => setCopied(false), 1500)
    } catch {
      toast.error('复制失败，请检查剪贴板权限')
    }
  }

  return (
    <div className='space-y-2 border-t border-[var(--hairline)] pt-2.5'>
      <div className='flex flex-wrap items-center justify-between gap-2'>
        <div className='flex flex-wrap items-center gap-1.5 text-[11px]'>
          <span className='font-medium text-foreground'>发往 JEV 的正文</span>
          <span className='font-mono text-[var(--text-tertiary)] tabular-nums'>
            {input.truncated
              ? `前 ${shownChars.toLocaleString()} / 共 ${input.chars.toLocaleString()} 字符`
              : `${input.chars.toLocaleString()} 字符`}
          </span>
          {input.truncated ? (
            <span className='rounded-md bg-[var(--status-warn-bg)] px-1.5 py-0.5 text-[10px] font-medium text-[var(--status-warn)]'>
              日志已截断
            </span>
          ) : null}
        </div>
        <div className='flex items-center gap-1'>
          {expandable ? (
            <Button
              type='button'
              variant='ghost'
              size='sm'
              className='h-6 gap-1 px-2 text-[11px]'
              onClick={() => setExpanded((prev) => !prev)}
            >
              {expanded ? (
                <>
                  <ChevronUp className='h-3 w-3' aria-hidden='true' />
                  收起
                </>
              ) : (
                <>
                  <ChevronDown className='h-3 w-3' aria-hidden='true' />
                  展开
                </>
              )}
            </Button>
          ) : null}
          <Button
            type='button'
            variant='ghost'
            size='sm'
            className='h-6 gap-1 px-2 text-[11px]'
            onClick={() => void handleCopy()}
          >
            {copied ? (
              <Check className='h-3 w-3' aria-hidden='true' />
            ) : (
              <Copy className='h-3 w-3' aria-hidden='true' />
            )}
            {copied ? '已复制' : '复制'}
          </Button>
        </div>
      </div>
      <pre
        data-testid='jev-sent-body'
        className={cn(
          'overflow-auto rounded-md border border-[var(--hairline)] bg-muted/30 p-2.5 font-mono text-[11px] leading-relaxed break-words whitespace-pre-wrap text-foreground select-text',
          expanded ? 'max-h-[65vh]' : 'max-h-72'
        )}
      >
        {input.text}
      </pre>
    </div>
  )
}
