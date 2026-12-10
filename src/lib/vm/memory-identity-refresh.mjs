/**
 * Refresh a slot's recorded guest identity after a manual memory change.
 *
 * The guest probe reads the cgroup limit as `memory_bytes`, so raising (or
 * lowering) a slot's memory by hand leaves the recorded hardware on the old
 * figure until the next collection. The panel PATCH calls this best-effort,
 * after it has answered: the probe is a `docker exec`, so it must never delay
 * the response, and a slot that is gone, stopped or profile-backed is skipped.
 *
 * Hardware owned by a `machine_profile` is deliberately not taken from the
 * probe (`mergeGuestFingerprint` keeps it), so collecting there would only
 * write telemetry for no gain.
 */
import { collectSlotIdentity } from './guest-identity.mjs'
import { getVm } from './vm-registry.mjs'

/**
 * Same decision `mergeGuestFingerprint` makes: a machine profile with an OS
 * family (or an already profile-derived fingerprint) owns the slot's hardware.
 */
export function profileOwnsHardware(vm) {
  const mp = vm?.machine_profile && typeof vm.machine_profile === 'object' ? vm.machine_profile : null
  return Boolean(mp?.os_family || vm?.fingerprint?.os_family)
}

const UNAVAILABLE = new Set(['stopped', 'dead', 'error', 'disabled'])

function skipReason(vm) {
  if (!vm) return 'vm_gone'
  if (UNAVAILABLE.has(String(vm.status || '').toLowerCase()) || vm.runtime?.stopped === true) return 'slot_stopped'
  if (profileOwnsHardware(vm)) return 'profile_owns_hardware'
  return ''
}

/**
 * Build a refresher. A pass for one slot never runs concurrently with itself:
 * a change while a pass is running sets one trailing pass, which re-reads the
 * slot and the cgroup, so `n` quick edits cost at most two probes.
 */
export function createMemoryIdentityRefresher({
  collect = collectSlotIdentity,
  readVm = (projectRoot, id) => getVm(projectRoot, id),
  log = console,
  defer = (fn) => setImmediate(fn),
} = {}) {
  const inflight = new Map()

  const warn = (vmId, message) => {
    try {
      log?.warn?.(`[identity-refresh] ${vmId} ${message}`)
    } catch {}
  }

  async function pass(projectRoot, vmId) {
    let vm = null
    try {
      vm = readVm(projectRoot, vmId)
    } catch (error) {
      warn(vmId, `record unreadable: ${error?.message || error}`)
      return
    }
    if (skipReason(vm)) return
    try {
      const result = await collect(projectRoot, vm)
      if (result?.ok === false) {
        warn(vmId, `collect failed: ${result.error || result.code || 'unknown'}`)
      }
    } catch (error) {
      warn(vmId, `collect threw: ${error?.message || error}`)
    }
  }

  async function drain(projectRoot, vmId, state) {
    try {
      do {
        state.rerun = false
        await pass(projectRoot, vmId)
      } while (state.rerun)
    } finally {
      inflight.delete(vmId)
    }
  }

  /** Schedule a background pass. Returns false when one was already running. */
  function refresh(projectRoot, vmId) {
    const id = String(vmId ?? '').trim()
    if (!projectRoot || !id) return false
    const running = inflight.get(id)
    if (running) {
      running.rerun = true
      return false
    }
    const state = { rerun: false }
    inflight.set(id, state)
    try {
      defer(() => {
        drain(projectRoot, id, state).catch((error) => warn(id, `refresh failed: ${error?.message || error}`))
      })
    } catch (error) {
      inflight.delete(id)
      warn(id, `schedule failed: ${error?.message || error}`)
    }
    return true
  }

  return { refresh }
}

export const { refresh: refreshSlotIdentityAfterMemoryChange } = createMemoryIdentityRefresher()
