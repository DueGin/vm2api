import assert from 'node:assert/strict'
import test from 'node:test'
import {
  VM_CREATE_POOL_IDS_MAX,
  normalizeCreatePoolIds,
  planNewVmPoolJoin,
} from '../../src/lib/admin/scheduler-pools-routes.mjs'

const claudeVm = { id: 'vm-new', kernel: 'cli-node', dataplane: 'cli-node' }
const cragVm = { id: 'vm-new', dataplane: 'crag', runtime_kind: 'crag' }
const codexVm = { id: 'vm-new', platform: 'openai', family: 'codex' }

function pool(id, extra = {}) {
  return {
    id,
    name: id,
    enabled: true,
    exclusive_members: false,
    provider_scope: 'anthropic',
    system_prompt_mode: 'inherit_global',
    members: [],
    ...extra,
  }
}

test('normalizeCreatePoolIds defaults to empty, trims and dedupes, and rejects malformed input', () => {
  assert.deepEqual(normalizeCreatePoolIds(undefined), [])
  assert.deepEqual(normalizeCreatePoolIds(null), [])
  assert.deepEqual(normalizeCreatePoolIds([' pool_a ', 'pool_a', '', 'pool_b']), ['pool_a', 'pool_b'])
  assert.equal(normalizeCreatePoolIds('pool_a'), null)
  assert.equal(normalizeCreatePoolIds([1]), null)
  assert.equal(normalizeCreatePoolIds(Array.from({ length: VM_CREATE_POOL_IDS_MAX + 1 }, (_, i) => `p${i}`)), null)
})

test('planNewVmPoolJoin plans one active member per selected pool and nothing when none is selected', () => {
  assert.deepEqual(planNewVmPoolJoin({ poolIds: [], vm: claudeVm, allPools: [pool('a')] }), {
    joins: [],
    warnings: [],
  })
  const plan = planNewVmPoolJoin({
    poolIds: ['a', 'm'],
    vm: claudeVm,
    allPools: [pool('a'), pool('m', { provider_scope: 'mixed' }), pool('x')],
  })
  assert.deepEqual(
    plan.joins.map((j) => j.pool.id),
    ['a', 'm'],
  )
  assert.deepEqual(plan.joins[0].member, {
    node_type: 'claude_vm',
    node_id: 'vm-new',
    enabled: true,
    member_role: 'active',
    weight_tier_override: null,
    sub_weight_override: null,
  })
  assert.deepEqual(plan.warnings, [])
})

test('planNewVmPoolJoin rejects unknown pools and pools of another provider', () => {
  assert.throws(
    () => planNewVmPoolJoin({ poolIds: ['gone'], vm: claudeVm, allPools: [pool('a')] }),
    (e) => e.code === 'pool_not_found' && e.status === 404 && e.pool_id === 'gone',
  )
  assert.throws(
    () => planNewVmPoolJoin({ poolIds: ['o'], vm: claudeVm, allPools: [pool('o', { provider_scope: 'openai' })] }),
    (e) => e.code === 'pool_scope_mismatch' && e.status === 400,
  )
  assert.throws(
    () => planNewVmPoolJoin({ poolIds: ['a'], vm: codexVm, allPools: [pool('a')] }),
    (e) => e.code === 'pool_scope_mismatch',
  )
  const codexPlan = planNewVmPoolJoin({
    poolIds: ['o'],
    vm: codexVm,
    allPools: [pool('o', { provider_scope: 'openai', system_prompt_mode: 'passthrough' })],
  })
  assert.equal(codexPlan.joins[0].member.node_type, 'codex_vm')
})

test('planNewVmPoolJoin treats earlier selected pools as holders for the cross-pool rules', () => {
  // 同时勾选两个独占池：第二个池看到第一个池已持有新槽位。
  assert.throws(
    () =>
      planNewVmPoolJoin({
        poolIds: ['a', 'b'],
        vm: claudeVm,
        allPools: [pool('a', { exclusive_members: true }), pool('b')],
      }),
    (e) => e.code === 'exclusive_member_conflict',
  )
  // cli-node 槽位不能同时进不同 System Prompt 模式的启用池。
  assert.throws(
    () =>
      planNewVmPoolJoin({
        poolIds: ['a', 'b'],
        vm: claudeVm,
        allPools: [pool('a'), pool('b', { system_prompt_mode: 'zero_inject' })],
      }),
    (e) => e.code === 'cli_node_prompt_conflict',
  )
  // 停用的池不参与 System Prompt 冲突判定。
  assert.equal(
    planNewVmPoolJoin({
      poolIds: ['a', 'b'],
      vm: claudeVm,
      allPools: [pool('a'), pool('b', { system_prompt_mode: 'zero_inject', enabled: false })],
    }).joins.length,
    2,
  )
  // CRAG 槽位按 D1 允许跨模式，只给风控提示。
  const crag = planNewVmPoolJoin({
    poolIds: ['a', 'b'],
    vm: cragVm,
    allPools: [pool('a'), pool('b', { system_prompt_mode: 'zero_inject' })],
  })
  assert.equal(crag.joins.length, 2)
  assert.equal(crag.warnings.length, 1)
  assert.equal(crag.warnings[0].code, 'crag_cross_prompt')
})

test('planNewVmPoolJoin is not blocked by a stale row left in the same pool by a deleted slot', () => {
  const stale = { node_type: 'claude_vm', node_id: 'vm-new', enabled: false, member_role: 'standby' }
  const plan = planNewVmPoolJoin({
    poolIds: ['a'],
    vm: claudeVm,
    allPools: [pool('a', { members: [stale] })],
  })
  assert.equal(plan.joins.length, 1)
  assert.equal(plan.joins[0].member.enabled, true)
})
