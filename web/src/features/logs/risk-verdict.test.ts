import { describe, expect, it } from 'vitest'
import { riskVerdict } from './risk-verdict'

type Row = Parameters<typeof riskVerdict>[0]

function row(over: Partial<Row> = {}): Row {
  return {
    via: null,
    intercept: null,
    errorCode: null,
    errorMessage: null,
    errorDetails: null,
    stopReason: null,
    ...over,
  }
}

describe('riskVerdict', () => {
  it('上游拒答：请求发到官方后被拒，给出拒答类型', () => {
    const v = riskVerdict(
      row({
        via: 'refusal-guard',
        errorCode: 'refusal_guard',
        errorMessage:
          'API Error: Claude Code is unable to respond to this request, which appears to violate our Usage Policy',
        errorDetails: { blocked_by: 'upstream', risk_bucket: 'policy' },
      })
    )
    expect(v.decider).toBe('upstream')
    expect(v.title).toBe('官方上游拒绝')
    expect(v.rule).toBe('Unable to Respond · 上游策略违规')
    expect(v.note).toBe('请求已发往官方上游，由官方上游拒绝。')
  })

  it('上游拒答：优先使用日志记下的 ban_reason', () => {
    const v = riskVerdict(
      row({
        errorCode: 'upstream_invalid_request',
        errorDetails: {
          risk_bucket: 'policy',
          ban_reason: 'upstream:flagged_session',
        },
      })
    )
    expect(v.decider).toBe('upstream')
    expect(v.rule).toBe('Flag Session · 上游已标记会话')
  })

  it('前置审核放行后上游拒答（漏放 + 疑似误拒）', () => {
    const v = riskVerdict(
      row({
        via: 'jev',
        errorCode: 'policy_blocked',
        errorDetails: { gate_miss: true, risk_bucket: 'policy_suspect' },
      })
    )
    expect(v.decider).toBe('upstream')
    expect(v.rule).toBe('Usage Policy · 上游使用政策拒答')
    expect(v.note).toContain('本系统前置审核已放行')
    expect(v.note).toContain('疑似上游误拒')
  })

  it('上游 400 分类、第三方客户端、鉴权失败、Gemini 429', () => {
    expect(
      riskVerdict(
        row({
          errorDetails: {
            risk_bucket: 'protocol',
            upstream_400_category: 'tool_pair_broken',
          },
        })
      ).rule
    ).toBe('上游 400 · 工具调用历史配对损坏')
    expect(
      riskVerdict(row({ errorDetails: { risk_bucket: 'third_party' } })).rule
    ).toBe('第三方客户端被拒（按额外用量计费）')
    expect(
      riskVerdict(row({ errorDetails: { risk_bucket: 'auth_suspect' } })).rule
    ).toBe('账号鉴权失败（401/403）')
    expect(
      riskVerdict(
        row({
          errorDetails: {
            risk_bucket: 'policy',
            gemini_429_scope: 'gemini',
            gemini_429_refusal: true,
          },
        })
      ).rule
    ).toContain('Google 429 拒答')
  })

  it('会话封禁：本系统拦截，并说明起因是上游拒过', () => {
    const v = riskVerdict(
      row({
        via: 'refusal-guard',
        errorCode: 'refusal_guard',
        errorDetails: {
          blocked_by: 'session',
          ban_reason: 'upstream:unable_to_respond',
        },
        intercept: { kind: 'block', by: 'refusal', keyword: 'session' },
      })
    )
    expect(v.decider).toBe('gateway')
    expect(v.title).toBe('本系统拦截')
    expect(v.rule).toBe('会话封禁')
    expect(v.note).toContain(
      '被官方上游拒绝过（Unable to Respond · 上游策略违规）'
    )
    expect(v.note).toContain('没有发往上游')
  })

  it('会话封禁：起因是本系统审核', () => {
    expect(
      riskVerdict(
        row({ errorDetails: { blocked_by: 'session', ban_reason: 'jev:nsfw' } })
      ).note
    ).toContain('被本系统前置审核判定违规（色情）')
    expect(
      riskVerdict(
        row({ errorDetails: { blocked_by: 'device', ban_reason: 'distill' } })
      )
    ).toMatchObject({ rule: '设备封禁' })
  })

  it('拒答缓存：完全一致 / 相似度', () => {
    expect(
      riskVerdict(
        row({ intercept: { kind: 'block', by: 'refusal', keyword: 'exact' } })
      ).rule
    ).toBe('拒答缓存 · 完全一致')
    expect(
      riskVerdict(
        row({ errorDetails: { blocked_by: 'similar', score: 0.923 } })
      ).rule
    ).toBe('拒答缓存 · 相似 92%')
  })

  it('蒸馏检测、硬规则、前置审核', () => {
    expect(
      riskVerdict(
        row({
          via: 'distill-detect',
          intercept: { kind: 'block', by: 'distill', keyword: '<answer>' },
        })
      ).rule
    ).toBe('蒸馏检测 · 命中「<answer>」')
    expect(
      riskVerdict(
        row({
          intercept: {
            kind: 'block',
            by: 'hard-regex',
            keyword: 'WebFetch',
            rule: 'blocked_tool',
          },
        })
      ).rule
    ).toBe('禁用工具 · WebFetch')
    expect(
      riskVerdict(
        row({
          intercept: {
            kind: 'block',
            by: 'hard-regex',
            rule: 'system_prompt_rewrite',
          },
        })
      ).rule
    ).toBe('禁止改写系统提示词')
    expect(
      riskVerdict(
        row({ intercept: { kind: 'block', by: 'jev', keyword: 'abuse' } })
      ).rule
    ).toBe('前置审核 · 破限与攻击')
    expect(
      riskVerdict(
        row({ intercept: { kind: 'block', by: 'jev', keyword: 'unavailable' } })
      ).rule
    ).toBe('前置审核 · 审核服务不可用，按失败拦截')
  })

  it('本系统拦截优先于上游证据（会话封禁行里带 risk_bucket 也算本系统）', () => {
    expect(
      riskVerdict(
        row({
          errorDetails: {
            blocked_by: 'session',
            ban_reason: 'upstream:usage_policy',
            risk_bucket: 'policy',
          },
        })
      ).decider
    ).toBe('gateway')
  })

  it('只有审核分数、没有拦截证据 → 已放行', () => {
    expect(
      riskVerdict(
        row({
          via: 'cli-node',
          intercept: { kind: 'pass', by: 'jev' },
          errorDetails: { jev_score_usage_policy: 0.97 },
        })
      )
    ).toEqual({ decider: 'pass', title: '已放行', rule: null, note: null })
  })
})
