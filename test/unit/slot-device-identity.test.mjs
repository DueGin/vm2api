import test from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import {
  departedAccountPatch,
  findSlotHoldingAccount,
  previousSlotAccount,
  rotatedFingerprint,
  sameAccount,
} from '../../src/lib/identity/slot-device-identity.mjs'
import { createImportCommit } from '../../src/lib/oauth/import-commit.mjs'
import { syncSlotClaudeProfileJson, writeWorkerCredentialFile } from '../../src/lib/oauth/oauth-credentials.mjs'
import { loadVmIdentity } from '../../src/lib/identity/vm-identity.mjs'
import { syncSlotClaudeProfileFile } from '../../src/lib/vm/slot-seed.mjs'
import { NODE_CLAUDE_SETUP_PY } from '../../src/lib/transport/rust-kernel-supervisor.mjs'
import { createCliNodeGuard } from '../../src/lib/vm/cli-node-guard.mjs'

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

test('the pre-push profile sync aligns a slot with an id and leaves others alone', (t) => {
  const root = tmpRoot(t)
  const slotDir = path.join(root, 'vms', 'vm-01')
  home(root)
  assert.equal(syncSlotClaudeProfileFile({ id: 'vm-01', fingerprint: { device_id: A } }, slotDir).ok, true)
  assert.equal(readJson(path.join(slotDir, 'cli-home', '.claude', '.claude.json')).userID, A)

  const empty = path.join(root, 'vms', 'vm-02')
  home(root, 'vm-02')
  assert.equal(syncSlotClaudeProfileFile({ id: 'vm-02', fingerprint: {} }, empty).reason, 'no_device_id')
  assert.equal(fs.existsSync(path.join(empty, 'cli-home', '.claude', '.claude.json')), false)
  const codex = { id: 'vm-03', platform: 'openai', family: 'codex', fingerprint: { device_id: A } }
  assert.equal(syncSlotClaudeProfileFile(codex, path.join(root, 'vms', 'vm-03')).skipped, true)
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

test('findSlotHoldingAccount skips the slot itself and Codex slots', (t) => {
  const root = tmpRoot(t)
  writeVm(root, { id: 'vm-01', claude: { account_uuid: 'acc-1', email: 'one@x.io' } })
  writeVm(root, { id: 'vm-02', platform: 'openai', family: 'codex', claude: { email: 'two@x.io' } })
  assert.deepEqual(findSlotHoldingAccount(root, { email: 'ONE@x.io' }), { vm_id: 'vm-01', by: 'email' })
  assert.deepEqual(findSlotHoldingAccount(root, { account_uuid: 'acc-1' }), { vm_id: 'vm-01', by: 'account_uuid' })
  assert.equal(findSlotHoldingAccount(root, { account_uuid: 'acc-1' }, { exceptId: 'vm-01' }), null)
  assert.equal(findSlotHoldingAccount(root, { email: 'two@x.io' }), null)
  assert.equal(findSlotHoldingAccount(root, {}), null)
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

test('import refuses an account another slot holds unless sharing is explicit', async (t) => {
  const root = tmpRoot(t)
  writeVm(root, { id: 'vm-01', claude: { account_uuid: 'acc-1', email: 'one@x.io' } })
  const vmPath = writeVm(root, { id: 'vm-02', fingerprint: { device_id: B } })
  home(root, 'vm-02')
  const { commitImportedOauth } = importCommit(root)
  const refused = await withMock(() =>
    commitImportedOauth({
      vmId: 'vm-02',
      vmPath,
      existing: readJson(vmPath),
      oauth: GRANT({ email: 'one@x.io', account_uuid: 'acc-1' }),
      skipOfficialCc: true,
    }),
  )
  assert.equal(refused.ok, false)
  assert.equal(refused.status, 409)
  assert.equal(refused.error.code, 'account_bound_elsewhere')
  assert.equal(refused.error.vm_id, 'vm-01')
  assert.equal(fs.existsSync(path.join(root, 'vms', 'vm-02', 'cli-home', '.claude', 'credentials.json')), false)

  const shared = await withMock(() =>
    commitImportedOauth({
      vmId: 'vm-02',
      vmPath,
      existing: readJson(vmPath),
      oauth: GRANT({ email: 'one@x.io', account_uuid: 'acc-1' }),
      skipOfficialCc: true,
      allowSharedAccount: true,
    }),
  )
  assert.equal(shared.ok, true, shared.error?.message)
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

test('an export that names another account never inherits its uuid', async (t) => {
  const root = tmpRoot(t)
  const dir = home(root, 'vm-01')
  const vmPath = writeVm(root, {
    id: 'vm-01',
    claude: { account_uuid: 'acc-old', email: 'old@x.io' },
    fingerprint: { device_id: A },
  })
  const { importedCredentialFromOauth, commitImportedOauth } = importCommit(root)
  const existing = readJson(vmPath)
  // New email, no uuid: keeping the old uuid would claim the new grant is the old account.
  const emailOnly = importedCredentialFromOauth(GRANT({ email: 'new@x.io' }), existing)
  assert.equal(emailOnly.account_uuid, null)
  assert.equal(emailOnly.email, 'new@x.io')
  const sameEmail = importedCredentialFromOauth(GRANT({ email: 'OLD@x.io' }), existing)
  assert.equal(sameEmail.account_uuid, 'acc-old', 'the same account keeps its uuid')

  const result = await withMock(() =>
    commitImportedOauth({ vmId: 'vm-01', vmPath, existing, oauth: GRANT({ email: 'new@x.io' }), skipOfficialCc: true }),
  )
  assert.equal(result.ok, true, result.error?.message)
  const saved = readJson(vmPath)
  assert.equal(result.device_identity.rotated, true, 'a different account rotates the device id')
  assert.notEqual(saved.fingerprint.device_id, A)
  assert.equal(saved.claude.account_uuid, undefined)
  assert.equal(readJson(path.join(dir, '.claude', '.claude.json')).userID, saved.fingerprint.device_id)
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

test('node onboarding seeds the slot device id only into an empty CLI config', (t) => {
  const root = tmpRoot(t)
  const script = path.join(root, 'setup.py')
  fs.writeFileSync(script, NODE_CLAUDE_SETUP_PY)
  const run = (homeDir, ...args) => {
    fs.mkdirSync(homeDir, { recursive: true })
    return spawnSync('python3', ['-I', script, ...args], { env: { HOME: homeDir, PATH: process.env.PATH } })
  }
  const fresh = path.join(root, 'fresh')
  const seeded = run(fresh, A)
  if (seeded.error?.code === 'ENOENT') return t.skip('python3 not available')
  assert.equal(seeded.status, 0, String(seeded.stderr))
  assert.equal(readJson(path.join(fresh, '.claude', '.claude.json')).userID, A)
  assert.equal(readJson(path.join(fresh, '.claude.json')).userID, undefined)

  const kept = path.join(root, 'kept')
  fs.mkdirSync(path.join(kept, '.claude'), { recursive: true })
  fs.writeFileSync(path.join(kept, '.claude', '.claude.json'), JSON.stringify({ userID: C }))
  assert.equal(run(kept, A).status, 0)
  assert.equal(readJson(path.join(kept, '.claude', '.claude.json')).userID, C, 'a CLI id is never replaced')

  const invalid = path.join(root, 'invalid')
  assert.equal(run(invalid, 'not-a-device-id').status, 0)
  assert.equal(readJson(path.join(invalid, '.claude', '.claude.json')).userID, undefined)
  assert.deepEqual(
    fs.readdirSync(path.join(fresh, '.claude')).filter((name) => name.startsWith('.kin-setup')),
    [],
  )
})

test('the node guard passes the slot device id to the onboarding setup', async () => {
  const execed = []
  const node = {
    id: 'vm-node-01',
    status: 'running',
    node_id: 'node-test',
    runtime: { container: 'kin-vm-node-01', user: '10001:987' },
    fingerprint: { device_id: A },
  }
  const guard = createCliNodeGuard({
    listTargets: () => [node],
    exec: async (_connect, container, Cmd, opts) => execed.push({ container, Cmd, opts }),
    logger: { warn() {} },
    hostFor: () => ({ bakedKernel: true, native: false, dockerApi: () => ({}), execUser: (v) => v.runtime.user }),
  })
  await guard.tick()
  const setup = execed.find((e) => e.Cmd[0] === 'python3')
  assert.ok(setup, JSON.stringify(execed))
  assert.equal(setup.Cmd.at(-2), NODE_CLAUDE_SETUP_PY)
  assert.equal(setup.Cmd.at(-1), A)
})
