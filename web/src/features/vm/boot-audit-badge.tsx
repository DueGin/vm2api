import type { MouseEvent } from 'react'
import type { Vm, VmBootAudit } from '@/types/panel-vm'
import { ShieldAlert, ShieldCheck } from 'lucide-react'
import { cn } from '@/lib/utils'
import { runtimeTypeOf } from '@/features/vm/machine-spec'

export type NormalizedBootAudit = {
  ok: boolean
  warnings: string[]
  imageId: string | null
  regularEtcTargets: boolean | null
  guestKernel: string | null
}

const WARNING_LABELS: Record<string, string> = {
  image_missing_regular_etc_targets: '基础镜像缺少 regular-etc-targets=1 标记',
  invalid_etc_file: '/etc 系统文件异常（软链或空文件）',
  timezone_mismatch: '/etc/timezone 与 TZ 不一致',
  localtime_mismatch: '/etc/localtime 与目标时区数据不一致',
  tzdata_check_unavailable: '容器内缺少 tzdata 校验数据',
  guest_check_unavailable: '容器内自检执行失败',
  image_id_missing: '无法读取容器镜像 ID',
  container_inspect_unavailable: '无法读取容器状态',
}

export function bootAuditWarningLabel(code: string): string {
  const trimmed = code.trim()
  if (trimmed.startsWith('readonly_bind_missing:')) {
    const target = trimmed.slice('readonly_bind_missing:'.length).trim()
    return target ? `缺少只读挂载 ${target}` : '缺少 /etc 只读挂载'
  }
  return WARNING_LABELS[trimmed] || trimmed
}

export function shortImageId(
  imageId: string | null | undefined
): string | null {
  const raw = String(imageId || '').trim()
  if (!raw) return null
  const hex = raw.startsWith('sha256:') ? raw.slice('sha256:'.length) : raw
  return hex.slice(0, 12) || null
}

export function bootAuditOf(
  vm: Pick<Vm, 'runtime' | 'runtime_type' | 'gemini'>
): NormalizedBootAudit | null {
  if (vm.gemini) return null
  if (runtimeTypeOf(vm) !== 'docker') return null
  const raw = vm.runtime?.boot_audit as VmBootAudit | null | undefined
  if (!raw || typeof raw !== 'object' || typeof raw.ok !== 'boolean') {
    return null
  }
  const warnings = Array.isArray(raw.warnings)
    ? raw.warnings
        .filter(
          (w): w is string => typeof w === 'string' && w.trim().length > 0
        )
        .map((w) => w.trim())
    : []
  const imageId =
    typeof raw.image_id === 'string' && raw.image_id.trim()
      ? raw.image_id.trim()
      : null
  const guestKernel =
    typeof raw.guest_kernel === 'string' && raw.guest_kernel.trim()
      ? raw.guest_kernel.trim()
      : null
  const regularEtcTargets =
    typeof raw.regular_etc_targets === 'boolean'
      ? raw.regular_etc_targets
      : null
  return {
    ok: raw.ok,
    warnings,
    imageId,
    regularEtcTargets,
    guestKernel,
  }
}

export function bootAuditSummaryText(audit: NormalizedBootAudit): string {
  if (audit.ok) return '镜像、只读挂载与时区检查通过'
  if (audit.warnings.length > 0) {
    return audit.warnings.map(bootAuditWarningLabel).join('；')
  }
  return '容器自检异常'
}

export function bootAuditTooltip(
  audit: NormalizedBootAudit,
  canDiagnose = false
): string {
  const lines: string[] = [
    audit.ok
      ? '启动自检通过：镜像、只读挂载与时区一致'
      : `启动自检异常：${bootAuditSummaryText(audit)}`,
  ]
  const shortId = shortImageId(audit.imageId)
  if (shortId) lines.push(`镜像 ID：${shortId}`)
  if (audit.guestKernel) lines.push(`实际内核：${audit.guestKernel}`)
  if (canDiagnose) lines.push('点击打开「恢复服务」实时诊断')
  return lines.join('\n')
}

const PILL_CLS =
  'inline-flex min-h-6 shrink-0 items-center justify-center gap-1 rounded-[4px] border px-1.5 py-px text-[10.5px] leading-[1.4] font-semibold transition-colors pointer-coarse:min-h-11'

export function BootAuditBadge({
  vm,
  compact = false,
  canDiagnose = false,
  onDiagnose,
  className,
}: {
  vm: Pick<Vm, 'runtime' | 'runtime_type' | 'gemini'>
  compact?: boolean
  canDiagnose?: boolean
  onDiagnose?: () => void
  className?: string
}) {
  const audit = bootAuditOf(vm)
  if (!audit) return null

  const clickable = canDiagnose && typeof onDiagnose === 'function'
  const toneCls = audit.ok
    ? cn(
        'border-emerald-500/35 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300',
        clickable && 'hover:bg-emerald-500/20'
      )
    : cn(
        'border-amber-500/45 bg-amber-500/12 text-amber-700 dark:text-amber-300',
        clickable && 'hover:bg-amber-500/20'
      )

  const label = audit.ok
    ? compact
      ? '自检通过'
      : '容器自检通过'
    : compact
      ? '自检异常'
      : audit.warnings.length > 0
        ? `容器自检异常（${audit.warnings.length} 项）`
        : '容器自检异常'

  const Icon = audit.ok ? ShieldCheck : ShieldAlert
  const title = bootAuditTooltip(audit, clickable)

  if (clickable) {
    const handleClick = (e: MouseEvent<HTMLButtonElement>) => {
      e.stopPropagation()
      onDiagnose()
    }
    return (
      <button
        type='button'
        data-row-stop=''
        data-boot-audit={audit.ok ? 'ok' : 'warn'}
        onClick={handleClick}
        title={title}
        className={cn(PILL_CLS, 'cursor-pointer', toneCls, className)}
      >
        <Icon className='size-2.5 shrink-0' aria-hidden='true' />
        <span>{label}</span>
      </button>
    )
  }

  return (
    <span
      data-boot-audit={audit.ok ? 'ok' : 'warn'}
      title={title}
      className={cn(PILL_CLS, toneCls, className)}
    >
      <Icon className='size-2.5 shrink-0' aria-hidden='true' />
      <span>{label}</span>
    </span>
  )
}
