import { QueryClient } from '@tanstack/react-query'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { api } from '@/lib/api'
import { SCHEDULER_POOLS_KEY } from '@/features/pools/queries'
import { refreshVmList } from './use-vm-list-refresh'

vi.mock('@/lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/lib/api')>()),
  api: vi.fn(),
}))

const apiMock = vi.mocked(api)

function client() {
  return new QueryClient({ defaultOptions: { queries: { retry: false } } })
}

describe('refreshVmList', () => {
  beforeEach(() => {
    apiMock.mockReset()
  })

  it('带 refresh=1 重读列表并写回缓存', async () => {
    apiMock.mockResolvedValue({
      items: [{ id: 'vm-13' }],
      pool_queue: { global_queue_depth: 0, queue_max: 8 },
    })
    const qc = client()
    qc.setQueryData(['panel', 'vms'], { items: [{ id: 'vm-old' }] })

    await refreshVmList(qc, { isAdmin: false })

    expect(apiMock).toHaveBeenCalledTimes(1)
    expect(apiMock).toHaveBeenCalledWith('/api/panel/vms?refresh=1')
    expect(qc.getQueryData(['panel', 'vms'])).toEqual({
      items: [{ id: 'vm-13' }],
      pool_queue: { global_queue_depth: 0, queue_max: 8 },
      main_pools: undefined,
    })
  })

  it('管理员同时让出口、分组池、Gemini 环境失效', async () => {
    apiMock.mockResolvedValue({ items: [] })
    const qc = client()
    qc.setQueryData(['panel', 'proxies'], [])
    qc.setQueryData(SCHEDULER_POOLS_KEY, [])
    const spy = vi.spyOn(qc, 'invalidateQueries')

    await refreshVmList(qc, { isAdmin: true })

    const keys = spy.mock.calls.map((c) => c[0]?.queryKey)
    expect(keys).toContainEqual(['panel', 'proxies'])
    expect(keys).toContainEqual(SCHEDULER_POOLS_KEY)
    expect(keys).toHaveLength(3)
  })

  it('非管理员不碰其他查询；接口失败时抛出且不改缓存', async () => {
    apiMock.mockRejectedValue(new Error('boom'))
    const qc = client()
    qc.setQueryData(['panel', 'vms'], { items: [{ id: 'vm-old' }] })
    const spy = vi.spyOn(qc, 'invalidateQueries')

    await expect(refreshVmList(qc, { isAdmin: false })).rejects.toThrow('boom')
    expect(spy).not.toHaveBeenCalled()
    expect(qc.getQueryData(['panel', 'vms'])).toEqual({
      items: [{ id: 'vm-old' }],
    })
  })
})
