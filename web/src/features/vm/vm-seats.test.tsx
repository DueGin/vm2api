import type { Vm } from '@/types/panel-vm'
import { renderToStaticMarkup } from 'react-dom/server'
import { describe, expect, it } from 'vitest'
import { VmSeats } from './vm-rack-blade'

function text(vm: Partial<Vm>, compact = false) {
  return renderToStaticMarkup(<VmSeats vm={vm as Vm} compact={compact} />)
    .replace(/<[^>]+>/g, ' ')
    .replace(/\s+/g, ' ')
    .trim()
}

describe('VmSeats', () => {
  it('shows a held idle session as a seat but zero requests in flight', () => {
    const out = text({
      id: 'vm-01',
      seats_used: 1,
      seats_max: 5,
      max_concurrency: 4,
      seat_sessions: [
        {
          index: 1,
          session_id: 's-1',
          state: 'held',
          inflight: 0,
        } as NonNullable<Vm['seat_sessions']>[number],
      ],
    })
    expect(out).toContain('执行位 1 /5')
    expect(out).toContain('请求中 0 /4')
  })

  it('counts running requests against max_concurrency', () => {
    const out = text({
      id: 'vm-01',
      seats_used: 2,
      seats_max: 5,
      max_concurrency: 4,
      seat_sessions: [
        { index: 1, session_id: 'a', state: 'active', inflight: 3 },
        { index: 2, session_id: 'b', state: 'active', inflight: 1 },
      ] as NonNullable<Vm['seat_sessions']>,
    })
    expect(out).toContain('请求中 4 /4')
  })

  it('marks an unknown concurrency cap with a dash, but keeps a real 0', () => {
    expect(text({ id: 'vm-01', seats_used: 0, seats_max: 5 })).toContain(
      '请求中 0 /—'
    )
    expect(
      text({ id: 'vm-01', seats_used: 0, seats_max: 5, max_concurrency: 0 })
    ).toContain('请求中 0 /0')
  })

  it('keeps the compact rack unit and Gemini rows without the request meter', () => {
    const compact = text(
      { id: 'vm-01', seats_used: 1, seats_max: 5, max_concurrency: 4 },
      true
    )
    expect(compact).not.toContain('请求中')
    expect(compact).toContain('1 /5')

    const gemini = text({
      id: 'g-1',
      seats_used: 1,
      seats_max: 3,
      gemini: {} as Vm['gemini'],
    })
    expect(gemini).toContain('在途 1 /3')
    expect(gemini).not.toContain('请求中')
  })
})
