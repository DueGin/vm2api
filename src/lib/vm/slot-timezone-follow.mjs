/**
 * Bound slots follow a moved exit.
 *
 * ProxyPool re-reads the location of bound rows (`geo_refresh_min`) and emits
 * `geo-change` when the exit IP or zone moved, `geo-error` when the re-read
 * failed. Each bound slot re-syncs its zone from the fresh location (a pinned
 * zone stays, see proxy-timezone.mjs); persistVmTimezone already hot-writes
 * kernel.json, the same file the panel edits when the operator sets a zone.
 */
import { writeKernelConfig } from '../transport/rust-kernel-supervisor.mjs'
import { syncVmTimezoneFromProxy } from './proxy-timezone.mjs'
import { getVm } from './vm-registry.mjs'
import { isCodexVm } from './vm-kind.mjs'

export async function followExitGeoChange(
  change,
  { projectRoot, proxyPool, getRouting = () => ({}), writeKernel = writeKernelConfig, log = console } = {},
) {
  const from = change?.from || {}
  const to = change?.to || {}
  if (from.ip && to.ip && from.ip !== to.ip) {
    // The exit itself moved: the accounts on it now come from a new address.
    log.warn?.(
      JSON.stringify({
        event: 'proxy-exit-ip-changed',
        proxy_id: change.proxy_id,
        from_ip: from.ip,
        to_ip: to.ip,
        from_timezone: from.timezone || null,
        to_timezone: to.timezone || null,
        vm_ids: change.bound_vm_ids || [],
      }),
    )
  }
  const results = []
  for (const vmId of change?.bound_vm_ids || []) {
    // The slot may have been rebound to another exit since the read started.
    if (getVm(projectRoot, vmId)?.proxy?.id !== change.proxy_id) continue
    const synced = await syncVmTimezoneFromProxy(projectRoot, proxyPool, vmId, {
      proxyId: change.proxy_id,
      detect: false,
      geoError: change.error,
    })
    let kernelHot = false
    if (synced.applied) {
      const vm = getVm(projectRoot, vmId)
      // Codex slots have no Rust kernel config to hot-write.
      if (vm && !isCodexVm(vm)) {
        try {
          kernelHot = writeKernel(projectRoot, vm, { routing: getRouting(), timezone: vm.timezone })?.changed === true
        } catch {}
      }
    }
    results.push({ vm_id: vmId, ...synced, kernel_hot: kernelHot })
  }
  return results
}

export function followExitGeoChanges({ projectRoot, proxyPool, getRouting = () => ({}), writeKernel, log = console }) {
  const deps = { projectRoot, proxyPool, getRouting, writeKernel, log }
  const onChange = (change) => {
    followExitGeoChange(change, deps).catch((err) => {
      log?.warn?.(`[proxy-geo] follow failed for ${change?.proxy_id}: ${err?.message || err}`)
    })
  }
  proxyPool.on('geo-change', onChange)
  proxyPool.on('geo-error', onChange)
  return () => {
    proxyPool.off('geo-change', onChange)
    proxyPool.off('geo-error', onChange)
  }
}
