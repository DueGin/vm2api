import { useCallback, useRef, useState } from 'react'
import { type QueryClient, useQueryClient } from '@tanstack/react-query'
import { toast } from 'sonner'
import { geminiInventoryOptions } from '@/features/import/gemini-environments'
import { SCHEDULER_POOLS_KEY } from '@/features/pools/queries'
import { proxiesQueryOptions } from '@/features/proxies/queries'
import { fetchVmsList, vmsListQueryOptions } from '@/features/vm/queries'

/**
 * 列表绕过服务端缓存强制重读（`?refresh=1`）后写回查询缓存；
 * 管理员顺带重读页面上用到的出口、分组池和 Gemini 环境。
 */
export async function refreshVmList(
  qc: QueryClient,
  { isAdmin }: { isAdmin: boolean }
) {
  const listKey = vmsListQueryOptions().queryKey
  // 先停掉正在跑的 5 秒轮询，免得它稍后把旧缓存写回来。
  await qc.cancelQueries({ queryKey: listKey, exact: true })
  const sideQueries = isAdmin
    ? [
        qc.invalidateQueries({ queryKey: proxiesQueryOptions().queryKey }),
        qc.invalidateQueries({ queryKey: SCHEDULER_POOLS_KEY }),
        qc.invalidateQueries({ queryKey: geminiInventoryOptions().queryKey }),
      ]
    : []
  qc.setQueryData(listKey, await fetchVmsList({ refresh: true }))
  await Promise.all(sideQueries)
}

/** 虚拟机页的手动刷新按钮状态。 */
export function useVmListRefresh({ isAdmin }: { isAdmin: boolean }) {
  const qc = useQueryClient()
  const [refreshing, setRefreshing] = useState(false)
  const inFlight = useRef(false)

  const refresh = useCallback(async () => {
    if (inFlight.current) return
    inFlight.current = true
    setRefreshing(true)
    try {
      await refreshVmList(qc, { isAdmin })
    } catch (error) {
      toast.error(
        `刷新失败：${error instanceof Error ? error.message : String(error)}`
      )
    } finally {
      inFlight.current = false
      setRefreshing(false)
    }
  }, [qc, isAdmin])

  return { refresh, refreshing }
}
