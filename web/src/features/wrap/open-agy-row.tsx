import { useQuery } from '@tanstack/react-query'
import { Link } from '@tanstack/react-router'
import { CheckCircle2, Cpu, Loader2, TriangleAlert } from 'lucide-react'
import { GEMINI_MAINTENANCE_SECTION_ID } from '@/lib/gemini-recovery'
import { cn } from '@/lib/utils'
import { isDockerGeminiVm } from '@/lib/vm-kind'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { geminiInventoryOptions } from '@/features/import/gemini-operations'
import {
  geminiPayloadLabels,
  maintenanceQueryOptions,
} from '@/features/settings/gemini-maintenance'
import { vmsListQueryOptions } from '@/features/vm/queries'

export type OpenAgyKernelRowProps = {
  canEdit: boolean
}

export function OpenAgyKernelRow({ canEdit }: OpenAgyKernelRowProps) {
  const slots = useQuery({
    ...vmsListQueryOptions(),
    enabled: canEdit,
    select: (data) => data.items.filter(isDockerGeminiVm).length,
  })
  const maintenance = useQuery({
    ...maintenanceQueryOptions,
    enabled: canEdit,
  })
  const inventory = useQuery({
    ...geminiInventoryOptions(),
    enabled: canEdit,
  })

  const snapshot =
    maintenance.data?.available === true ? maintenance.data : undefined
  const invData = inventory.data?.available ? inventory.data : undefined
  const isOpenAgy =
    invData?.payload_mode === 'open_agy' ||
    invData?.kernel_backend === 'open_agy'
  const payload = isOpenAgy ? snapshot?.payload : undefined
  const payloadReady =
    isOpenAgy &&
    (payload?.state === 'installed' || invData?.payload_state === 'installed')
  const payloadLabel = payload
    ? (geminiPayloadLabels[payload.state] ?? payload.state)
    : payloadReady
      ? '已安装'
      : '未激活'
  const versionText = payload?.version || (payloadReady ? 'open-agy' : null)
  const cliVersion = payload?.cli_version || null
  const envCount = invData?.environments.length ?? 0
  const oauthEnvCount =
    invData?.environments.filter((env) => env.auth_method === 'oauth').length ??
    0
  const hostChecks = isOpenAgy
    ? (snapshot?.checks.filter((item) => item.id !== 'google_qualification') ??
      [])
    : []
  const passedHostChecks = hostChecks.filter(
    (item) => item.state === 'pass'
  ).length
  const failedHostChecks = hostChecks.filter(
    (item) => item.state === 'fail'
  ).length

  return (
    <div className='grid gap-3 p-4 sm:items-center sm:px-5 lg:grid-cols-[minmax(0,1fr)_auto]'>
      <div className='min-w-0'>
        <div className='flex flex-wrap items-center gap-2.5'>
          <Cpu aria-hidden='true' className='size-5 text-muted-foreground' />
          <h3 className='text-lg font-semibold'>Open AGY（Gemini 开源内核）</h3>
          <Badge variant='secondary'>开源免费 · ACP</Badge>
          <Badge variant='outline'>宿主服务</Badge>
          {canEdit && isOpenAgy ? (
            <Badge variant='default'>当前激活</Badge>
          ) : null}
        </div>

        <div className='mt-2 flex flex-wrap items-center gap-x-3 gap-y-1 text-base sm:text-sm'>
          {!canEdit ? (
            <span className='text-muted-foreground'>
              仅管理员可查看或管理 Open AGY 宿主内核
            </span>
          ) : inventory.isPending && !invData ? (
            <span className='inline-flex items-center gap-1.5 text-muted-foreground'>
              <Loader2
                aria-hidden='true'
                className='size-4 animate-spin motion-reduce:animate-none'
              />
              正在读取宿主状态…
            </span>
          ) : isOpenAgy ? (
            <>
              <span
                className={cn(
                  'inline-flex items-center gap-1.5',
                  payloadReady ? 'text-primary' : 'text-muted-foreground'
                )}
              >
                {payloadReady ? (
                  <CheckCircle2 aria-hidden='true' className='size-4' />
                ) : (
                  <TriangleAlert aria-hidden='true' className='size-4' />
                )}
                {payloadLabel}
              </span>
              {versionText ? (
                <span className='min-w-0 wrap-anywhere text-muted-foreground'>
                  当前：{versionText}
                  {cliVersion ? ` · CLI ${cliVersion}` : ''}
                </span>
              ) : null}
              <span className='text-muted-foreground'>
                服务：
                {snapshot
                  ? snapshot.service.active
                    ? '运行中'
                    : snapshot.service.installed
                      ? '已安装未运行'
                      : '未安装'
                  : '运行中'}
              </span>
              {hostChecks.length > 0 ? (
                <span
                  className={cn(
                    failedHostChecks > 0
                      ? 'text-destructive'
                      : 'text-muted-foreground'
                  )}
                >
                  宿主诊断：{passedHostChecks}/{hostChecks.length} 通过
                </span>
              ) : null}
            </>
          ) : (
            <span className='text-muted-foreground'>
              未激活（当前宿主机运行 CRAGGemini 或未启用{' '}
              <code className='font-mono text-xs'>
                --kernel-backend open_agy
              </code>
              ）
            </span>
          )}
        </div>

        {canEdit ? (
          <div className='mt-2 flex flex-wrap items-center gap-x-3 gap-y-1 text-sm text-muted-foreground'>
            <span>
              kin-agy-kernel + 官方未修改 agy CLI（每账号独立 UID / bwrap /
              netns 隔离），无需商业 CRAG 订阅
            </span>
            {isOpenAgy && envCount > 0 ? (
              <span>
                Gemini 环境 {envCount} 个（OAuth {oauthEnvCount} 个）
              </span>
            ) : null}
            <Link
              to='/vm'
              search={{ platform: 'gemini' }}
              className='m-tap inline-flex text-sm text-primary underline underline-offset-4'
            >
              创建 / 管理 Docker Gemini 槽位
              {slots.data != null ? '（' + slots.data + ' 个）' : ''}
            </Link>
            <Link
              to='/settings/$tab'
              params={{ tab: 'google-host' }}
              hash={GEMINI_MAINTENANCE_SECTION_ID}
              className='m-tap inline-flex text-sm text-primary underline underline-offset-4'
            >
              诊断与高级维护
            </Link>
          </div>
        ) : null}
      </div>

      {canEdit ? (
        <div className='flex flex-wrap gap-2'>
          <Button variant='outline' className='h-11' asChild>
            <Link
              to='/settings/$tab'
              params={{ tab: 'google-host' }}
              hash={GEMINI_MAINTENANCE_SECTION_ID}
            >
              诊断与宿主状态
            </Link>
          </Button>
          <Button className='h-11' asChild>
            <Link to='/import' search={{ tab: 'gemini' }}>
              导入 / 管理 Gemini 环境
            </Link>
          </Button>
        </div>
      ) : null}
    </div>
  )
}
