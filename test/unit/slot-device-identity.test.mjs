import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import {
  departedAccountPatch,
  previousSlotAccount,
  rotatedFingerprint,
  sameAccount,
} from '../../src/lib/identity/slot-device-identity.mjs'
import { createImportCommit } from '../../src/lib/oauth/import-commit.mjs'
import { syncSlotClaudeProfileJson, writeWorkerCredentialFile } from '../../src/lib/oauth/oauth-credentials.mjs'
import { loadVmIdentity } from '../../src/lib/identity/vm-identity.mjs'

const A = 'aa'.repeat(32)
const B = 'bb'.repeat(32)
const C = 'cc'.repeat(32)

function tmpRoot(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'kin-devid-'))
  t.after(() => fs.rmSync(root, { recursive: true, force: true }))
  return root
}

function home(root, id = 'vm-01') {
  const dir = path.join(root, 'vms', id, 'cli-home')
  fs.mkdirSync(path.join(dir, '.claude'), { recursive: true })
  return dir
}

function readJson(file) {
  return JSON.parse(fs.readFileSync(file, 'utf8'))
}

function writeVm(root, rec) {
  const file = path.join(root, 'vms', `${rec.id}.json`)
  fs.mkdirSync(path.dirname(file), { recursive: true })
  fs.writeFileSync(file, JSON.stringify(rec, null, 2))
  return file
}

test('a slot without machine_profile writes its own device id as the CLI userID', (t) => {
  const dir = home(tmpRoot(t))
  const own = path.join(dir, '.claude', '.claude.json')
  // The CLI generated its own install id before; the slot record is the one the gateway sends.
  fs.writeFileSync(own, JSON.stringify({ userID: C, machineID: 'guest-install', hasCompletedOnboarding: true }))
  const vm = { id: 'vm-01', fingerprint: { device_id: A } }
  syncSlotClaudeProfileJson(dir, vm, { workDir: '/run/kin/work', containerHome: '/home/kincli' })
  const cli = readJson(own)
  assert.equal(cli.userID, A)
  // A legacy slot's machineID belongs to its guest install: never replaced with the device id.
  assert.equal(cli.machineID, 'guest-install')
  const identity = loadVmIdentity({ vmId: 'vm-01', homeDir: dir, vm })
  assert.equal(identity.deviceId, A)
  assert.equal(identity.userId, A, 'the CLI and metadata.user_id carry one id')
  assert.equal(JSON.parse(identity.metadataUserId).device_id, A)
})

test('a 3-OS profile stays the device source and defines machineID', (t) => {
  const dir = home(tmpRoot(t))
  const vm = { id: 'vm-01', machine_profile: { device_id: B, machine_id: C }, fingerprint: { device_id: A } }
  syncSlotClaudeProfileJson(dir, vm, { workDir: '/run/kin/work', containerHome: '/home/kincli' })
  const cli = readJson(path.join(dir, '.claude', '.claude.json'))
  assert.equal(cli.userID, B)
  assert.equal(cli.machineID, C)
})

test('accounts compare by uuid, then email; unknown is not "different"', () => {
  assert.equal(sameAccount({ account_uuid: 'X' }, { account_uuid: 'x' }), true)
  assert.equal(sameAccount({ account_uuid: 'x' }, { account_uuid: 'y' }), false)
  assert.equal(sameAccount({ email: 'A@b.c' }, { email: 'a@b.c' }), true)
  assert.equal(sameAccount({ email: 'a@b.c' }, {}), null)
  assert.equal(sameAccount({}, {}), null)
})

test('the previous account survives a credential clear', () => {
  assert.deepEqual(previousSlotAccount({ claude: { email: 'live@x.io' } }), { account_uuid: '', email: 'live@x.io' })
  assert.equal(
    previousSlotAccount({ claude: {}, fingerprint: { departed_account: { account_uuid: 'gone' } } }).account_uuid,
    'gone',
  )
  assert.deepEqual(departedAccountPatch({ claude: { account_uuid: 'ACC', email: 'A@x.io' } }), {
    account_uuid: 'acc',
    email: 'a@x.io',
  })
  assert.equal(departedAccountPatch({ claude: {} }), null)
  assert.equal(departedAccountPatch({ platform: 'openai', family: 'codex', claude: { email: 'a@x.io' } }), null)
})

test('rotation keeps the computer and drops the previous user identity', () => {
  const next = rotatedFingerprint(
    {
      device_id: A,
      session_id: 's-old',
      hostname: 'box-1',
      guest_machine_id: 'f'.repeat(32),
      official_user_id: A,
      official_account_uuid: 'acc-old',
      identity_source: 'official-cc-init',
      departed_account: { email: 'old@x.io' },
    },
    { deviceId: B },
  )
  assert.equal(next.device_id, B)
  assert.notEqual(next.session_id, 's-old')
  assert.equal(next.hostname, 'box-1')
  assert.equal(next.guest_machine_id, 'f'.repeat(32))
  for (const key of ['official_user_id', 'official_account_uuid', 'identity_source', 'departed_account']) {
    assert.equal(next[key], undefined, key)
  }
})

function importCommit(root, overrides = {}) {
  return createImportCommit({
    cfg: { paths: { project: root } },
    proxyPool: { getProxyForVm: () => null },
    accountQuota: { rebindToVm() {}, clearGrantRevokeLeftover() {} },
    importWorkerCredential: async ({ homeDir }, credential) => ({
      ok: !!writeWorkerCredentialFile(homeDir, credential),
    }),
    ...overrides,
  })
}

async function withMock(fn) {
  const prev = process.env.KIN_CRS_MOCK
  process.env.KIN_CRS_MOCK = '1'
  try {
    return await fn()
  } finally {
    if (prev === undefined) delete process.env.KIN_CRS_MOCK
    else process.env.KIN_CRS_MOCK = prev
  }
}

const GRANT = (extra = {}) => ({
  access_token: 'sk-ant-oat01-T',
  refresh_token: 'sk-ant-ort01-T',
  expires_at: Math.floor(Date.now() / 1000) + 3600,
  ...extra,
})

test('a different account on a slot without machine_profile gets a new device id', async (t) => {
  const root = tmpRoot(t)
  const dir = home(root, 'vm-01')
  const own = path.join(dir, '.claude', '.claude.json')
  fs.writeFileSync(
    own,
    JSON.stringify({ userID: A, oauthAccount: { accountUuid: 'acc-old' }, hasCompletedOnboarding: true }),
  )
  const vmPath = writeVm(root, {
    id: 'vm-01',
    claude: {},
    fingerprint: {
      device_id: A,
      hostname: 'box-1',
      official_user_id: A,
      departed_account: { account_uuid: 'acc-old' },
    },
  })
  const { commitImportedOauth } = importCommit(root)
  const result = await withMock(() =>
    commitImportedOauth({
      vmId: 'vm-01',
      vmPath,
      existing: readJson(vmPath),
      oauth: GRANT({ email: 'new@x.io', account_uuid: 'acc-new' }),
      skipOfficialCc: true,
    }),
  )
  assert.equal(result.ok, true, result.error?.message)
  assert.equal(result.device_identity.rotated, true)
  const saved = readJson(vmPath)
  const fp = saved.fingerprint
  assert.notEqual(fp.device_id, A)
  assert.match(fp.device_id, /^[0-9a-f]{64}$/)
  assert.equal(fp.hostname, 'box-1')
  assert.equal(fp.departed_account, undefined)
  assert.equal(saved.machine_profile, undefined, 'a legacy slot is not converted to 3-OS')
  const cli = readJson(own)
  assert.equal(cli.userID, fp.device_id, 'the CLI and the slot record carry one device id')
  assert.equal(cli.hasCompletedOnboarding, true)
  const identity = loadVmIdentity({ vmId: 'vm-01', homeDir: dir, vm: saved, oauth: saved.claude })
  assert.equal(identity.deviceId, fp.device_id)
})

test('the same account re-imported keeps its device id', async (t) => {
  const root = tmpRoot(t)
  const dir = home(root, 'vm-01')
  fs.writeFileSync(path.join(dir, '.claude', '.claude.json'), JSON.stringify({ userID: A }))
  const vmPath = writeVm(root, {
    id: 'vm-01',
    claude: {},
    fingerprint: { device_id: A, departed_account: { email: 'one@x.io' } },
  })
  const { commitImportedOauth } = importCommit(root)
  const result = await withMock(() =>
    commitImportedOauth({
      vmId: 'vm-01',
      vmPath,
      existing: readJson(vmPath),
      oauth: GRANT({ email: 'ONE@x.io' }),
      skipOfficialCc: true,
    }),
  )
  assert.equal(result.ok, true, result.error?.message)
  assert.equal(result.device_identity.rotated, false)
  assert.equal(readJson(vmPath).fingerprint.device_id, A)
})

test('a refused credential import leaves the device id as it was', async (t) => {
  const root = tmpRoot(t)
  home(root)
  const vmPath = writeVm(root, {
    id: 'vm-01',
    claude: { account_uuid: 'acc-old' },
    fingerprint: { device_id: A, hostname: 'box-1' },
  })
  const { commitImportedOauth } = importCommit(root, { importWorkerCredential: async () => ({ ok: false }) })
  const result = await withMock(() =>
    commitImportedOauth({
      vmId: 'vm-01',
      vmPath,
      existing: readJson(vmPath),
      oauth: GRANT({ account_uuid: 'acc-new' }),
      skipOfficialCc: true,
    }),
  )
  assert.equal(result.error?.code, 'worker_credential_import_failed')
  assert.equal(readJson(vmPath).fingerprint.device_id, A)
})
