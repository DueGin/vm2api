import type { Vm } from '@/types/panel-vm'
import { renderToStaticMarkup } from 'react-dom/server'
import { describe, expect, it } from 'vitest'
import {
  BootAuditBadge,
  bootAuditOf,
  bootAuditSummaryText,
  bootAuditTooltip,
  bootAuditWarningLabel,
} from './boot-audit-badge'
import { VmPhysicalFeaturesCard } from './physical-features-card'

function dockerVm(bootAudit: NonNullable<Vm['runtime']>['boot_audit']): Vm {
  return {
    id: 'vm-08',
    name: '08',
    platform: 'anthropic',
    runtime_type: 'docker',
    runtime: {
      type: 'docker',
      image: 'ghcr.io/duegin/kin-os-ubuntu:24.04',
      image_id:
        'sha256:309108dafbaecce95904c25642b68ac367094cbdc775ac0250a3e5622698a8b1',
      guest_kernel: '6.8.0-151-generic',
      boot_audit: bootAudit,
    },
  }
}

describe('BootAuditBadge', () => {
  it('renders passing audit pill for Docker slots', () => {
    const vm = dockerVm({
      ok: true,
      warnings: [],
      image_id:
        'sha256:309108dafbaecce95904c25642b68ac367094cbdc775ac0250a3e5622698a8b1',
      regular_etc_targets: true,
      guest_kernel: '6.8.0-151-generic',
    })
    const html = renderToStaticMarkup(
      <BootAuditBadge vm={vm} compact canDiagnose onDiagnose={() => {}} />
    )
    expect(html).toContain('data-boot-audit="ok"')
    expect(html).toContain('自检通过')
    expect(html).toContain('309108dafbae')
    expect(html).toContain('6.8.0-151-generic')
  })

  it('renders warning pill with translated warnings when audit fails', () => {
    const vm = dockerVm({
      ok: false,
      warnings: [
        'image_missing_regular_etc_targets',
        'readonly_bind_missing:/etc/localtime',
        'localtime_mismatch',
      ],
      image_id: 'sha256:edf5a5e7b178',
      regular_etc_targets: false,
      guest_kernel: '6.8.0-151-generic',
    })
    const audit = bootAuditOf(vm)
    expect(audit?.ok).toBe(false)
    expect(bootAuditWarningLabel('readonly_bind_missing:/etc/localtime')).toBe(
      '缺少只读挂载 /etc/localtime'
    )
    expect(bootAuditSummaryText(audit!)).toContain(
      '基础镜像缺少 regular-etc-targets=1 标记'
    )
    expect(bootAuditTooltip(audit!, true)).toContain(
      '点击打开「恢复服务」实时诊断'
    )

    const html = renderToStaticMarkup(<BootAuditBadge vm={vm} />)
    expect(html).toContain('data-boot-audit="warn"')
    expect(html).toContain('容器自检异常（3 项）')
  })

  it('renders nothing for host, kvm, gemini, or unaudited slots', () => {
    expect(renderToStaticMarkup(<BootAuditBadge vm={dockerVm(null)} />)).toBe(
      ''
    )
    expect(
      renderToStaticMarkup(
        <BootAuditBadge
          vm={{
            ...dockerVm({ ok: true, warnings: [] }),
            runtime_type: 'kvm',
            runtime: { type: 'kvm', boot_audit: { ok: true, warnings: [] } },
          }}
        />
      )
    ).toBe('')
    expect(
      renderToStaticMarkup(
        <BootAuditBadge
          vm={{
            ...dockerVm({ ok: true, warnings: [] }),
            runtime_type: 'host',
            runtime: { type: 'host', boot_audit: { ok: true, warnings: [] } },
          }}
        />
      )
    ).toBe('')
  })

  it('shows boot audit summary inside VmPhysicalFeaturesCard for Docker slots', () => {
    const vm = dockerVm({
      ok: true,
      warnings: [],
      image_id: 'sha256:309108dafbae',
      regular_etc_targets: true,
      guest_kernel: '6.8.0-151-generic',
    })
    const html = renderToStaticMarkup(
      <VmPhysicalFeaturesCard vm={vm} collecting={false} onCollect={() => {}} />
    )
    expect(html).toContain('容器自检')
    expect(html).toContain('通过 · 镜像、只读挂载与时区检查通过 (309108dafbae)')
  })
})
