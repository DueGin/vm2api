/**
 * One device id per slot account.
 *
 * The slot's device id is the account-derived `machine_profile.device_id` (or the
 * legacy `fingerprint.device_id`). The official CLI carries its own install
 * `userID` on every request and 1P event, so the CLI's config file is written
 * from the slot record (`syncSlotClaudeProfileJson`) instead of being read back:
 * one id, never two.
 *
 * A different account on the same computer is a different user: a used slot gets
 * a new device id and session (3-OS slots re-derive `machine_profile`; legacy
 * slots rotate `fingerprint`), and the previous account's history is dropped.
 */
import crypto from 'node:crypto'
import { isCodexVm } from '../vm/vm-kind.mjs'
import { isHexDeviceId } from './workstation-fingerprint.mjs'

/** 64-hex, lower-cased, or '' when the value is not a device id. */
export function normalizeDeviceId(value) {
  const id = String(value || '')
    .trim()
    .toLowerCase()
  return isHexDeviceId(id) ? id : ''
}

export function newDeviceId() {
  return crypto.randomBytes(32).toString('hex')
}

/** Comparable account identity. */
export function accountIdentity(src = {}) {
  const s = src && typeof src === 'object' ? src : {}
  return {
    account_uuid: String(s.account_uuid || s.accountUuid || '')
      .trim()
      .toLowerCase(),
    email: String(s.email || s.email_address || s.emailAddress || '')
      .trim()
      .toLowerCase(),
  }
}

export function hasAccountIdentity(src = {}) {
  const id = accountIdentity(src)
  return !!(id.account_uuid || id.email)
}

/** true / false when both sides name an account; null when either side is unknown. */
export function sameAccount(a, b) {
  const x = accountIdentity(a)
  const y = accountIdentity(b)
  if (x.account_uuid && y.account_uuid) return x.account_uuid === y.account_uuid
  if (x.email && y.email) return x.email === y.email
  return null
}

/**
 * The account this slot last held: the slot record, then the account a credential
 * clear recorded (`fingerprint.departed_account`).
 */
export function previousSlotAccount(vm = {}) {
  const claude = vm?.claude && typeof vm.claude === 'object' ? vm.claude : {}
  if (hasAccountIdentity(claude)) return accountIdentity(claude)
  return accountIdentity(vm?.fingerprint?.departed_account)
}

/** Remember whose device id this slot carried before the credential is cleared. */
export function departedAccountPatch(vm = {}) {
  const claude = vm?.claude && typeof vm.claude === 'object' ? vm.claude : {}
  if (isCodexVm(vm) || !hasAccountIdentity(claude)) return null
  return accountIdentity(claude)
}

/** Fingerprint fields that describe the previous account's install, not the computer. */
const ACCOUNT_SCOPED_FP_KEYS = Object.freeze([
  'official_machine_id',
  'official_user_id',
  'official_account_uuid',
  'identity_source',
  'reconciled_at',
  'departed_account',
])

/**
 * New device id + session for a new user of the same computer, for slots without
 * a `machine_profile` (a 3-OS profile is account-derived and rotates itself).
 * Hostname / machine-id / MAC / guest identity stay.
 */
export function rotatedFingerprint(prev = {}, { deviceId = newDeviceId(), now = new Date().toISOString() } = {}) {
  const next = { ...(prev && typeof prev === 'object' ? prev : {}) }
  for (const key of ACCOUNT_SCOPED_FP_KEYS) delete next[key]
  next.device_id = deviceId
  next.session_id = crypto.randomUUID()
  next.reset_at = now
  next.updated_at = now
  return next
}
