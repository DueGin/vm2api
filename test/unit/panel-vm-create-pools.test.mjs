import '../fixtures/kin-computer-test-env.mjs'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import test from 'node:test'
import { createPanelHandler } from '../../src/lib/admin/panel-routes.mjs'
import { SchedulerPoolsRepo } from '../../src/lib/db/repos/scheduler-pools-repo.mjs'
import { seedEncryptedPackage } from '../fixtures/crag-license.mjs'
import { getTestPgUrl, openTestDatabase } from '../lib/pg-test-db.mjs'

const PG_URL = getTestPgUrl()

function createVm(project, db, body, { role = 'admin' } = {}) {
  const response = {}
  const handlePanel = createPanelHandler({
    cfg: { paths: { project } },
    routingConfig: {},
    apiKeyStore: { db, getById: () => null, authenticate: () => ({ ok: false }), reload: () => {} },
    // 普通用户留足自建配额，确保拦下来的是分组池权限而不是配额。
    panelUsers: { getById: () => ({ id: 'u-1', vm_create_quota: 5 }) },
    requireAuth(req) {
      if (role !== 'admin') {
        req.panelUser = 'tenant'
        req.apiKeyKind = 'session'
        req.panelRole = role
        req.panelUserId = 'u-1'
        return true
      }
      req.apiKeyKind = 'master'
      req.panelRole = 'admin'
      return true
    },
    json(_res, status, payload) {
      response.status = status
      response.body = payload
      return true
    },
    readBody: async () => body,
    proxyPool: {
      allocateForVm() {
        throw new Error('no healthy SOCKS5')
      },
      getProxyForVm() {
        return null
      },
      snapshot() {
        return { proxies: [] }
      },
    },
  })
  return handlePanel({ method: 'POST' }, {}, new URL('http://localhost/api/panel/vms/create')).then(() => response)
}

function withFixture(fn) {
  return async () => {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'kin-create-pools-'))
    const fx = await openTestDatabase({ prefix: 'vm_create_pools' })
    try {
      if (process.platform === 'linux' && process.arch === 'x64') {
        const wrap = path.join(root, 'share/wrap-cli')
        fs.mkdirSync(wrap, { recursive: true })
        for (const file of ['kin-kernel.bin', 'cli-node']) fs.writeFileSync(path.join(wrap, file), 'fixture')
        seedEncryptedPackage(root)
      }
      await fn({ root, db: fx.db, repo: new SchedulerPoolsRepo(fx.db) })
    } finally {
      await fx.close()
      fs.rmSync(root, { recursive: true, force: true })
    }
  }
}

const BODY = { runtime_type: 'docker', start: false, auto_allocate_proxy: false }
const vmFiles = (root) => fs.readdirSync(path.join(root, 'vms')).filter((f) => f.endsWith('.json'))

test(
  'admin create joins the selected pools after the existing members',
  { skip: !PG_URL },
  withFixture(async ({ root, db, repo }) => {
    const a = repo.insert({ id: 'pool_a', name: 'A', provider_scope: 'anthropic' })
    const m = repo.insert({ id: 'pool_m', name: 'M', provider_scope: 'mixed' })
    repo.setMembers(a.id, [
      { node_type: 'claude_vm', node_id: 'vm-old', enabled: true, member_role: 'standby', member_order: 5 },
    ])
    const response = await createVm(root, db, { ...BODY, pool_ids: [a.id, m.id] })
    assert.equal(response.status, 200, JSON.stringify(response.body))
    const id = response.body.data.vm.id
    assert.deepEqual(response.body.data.pools_joined, [a.id, m.id])
    assert.equal(response.body.data.pool_error, undefined)
    const membersA = repo.listMembers(a.id)
    assert.deepEqual(
      membersA.map((x) => [x.node_id, x.member_role, x.member_order]),
      [
        ['vm-old', 'standby', 5],
        [id, 'active', 6],
      ],
    )
    assert.deepEqual(
      repo.listMembers(m.id).map((x) => [x.node_type, x.node_id, x.enabled]),
      [['claude_vm', id, true]],
    )
  }),
)

test(
  'create without pool_ids leaves pools alone and returns no pool fields',
  { skip: !PG_URL },
  withFixture(async ({ root, db, repo }) => {
    const a = repo.insert({ id: 'pool_a', name: 'A', provider_scope: 'anthropic' })
    const response = await createVm(root, db, BODY)
    assert.equal(response.status, 200, JSON.stringify(response.body))
    assert.equal(response.body.data.pools_joined, undefined)
    assert.deepEqual(repo.listMembers(a.id), [])
  }),
)

test(
  'a bad pool selection rejects the create before the slot is written',
  { skip: !PG_URL },
  withFixture(async ({ root, db, repo }) => {
    repo.insert({ id: 'pool_o', name: 'O', provider_scope: 'openai' })
    repo.insert({ id: 'pool_x', name: 'X', provider_scope: 'anthropic', exclusive_members: true })
    repo.insert({ id: 'pool_y', name: 'Y', provider_scope: 'anthropic' })
    for (const [poolIds, status, code] of [
      [['pool_missing'], 404, 'pool_not_found'],
      [['pool_o'], 400, 'pool_scope_mismatch'],
      [['pool_x', 'pool_y'], 400, 'exclusive_member_conflict'],
      ['pool_x', 400, 'invalid_pool_ids'],
    ]) {
      const response = await createVm(root, db, { ...BODY, pool_ids: poolIds })
      assert.equal(response.status, status, JSON.stringify(response.body))
      assert.equal(response.body.error.code, code)
    }
    const dir = path.join(root, 'vms')
    assert.deepEqual(fs.existsSync(dir) ? vmFiles(root) : [], [])
    assert.deepEqual(repo.listMembers('pool_x'), [])
    assert.deepEqual(repo.listMembers('pool_y'), [])
  }),
)

test(
  'non-admin creators cannot pick pools',
  { skip: !PG_URL },
  withFixture(async ({ root, db, repo }) => {
    repo.insert({ id: 'pool_a', name: 'A', provider_scope: 'anthropic' })
    const response = await createVm(root, db, { ...BODY, pool_ids: ['pool_a'] }, { role: 'user' })
    assert.equal(response.status, 403, JSON.stringify(response.body))
    assert.equal(response.body.error.code, 'pool_join_forbidden')
    assert.deepEqual(repo.listMembers('pool_a'), [])
  }),
)
