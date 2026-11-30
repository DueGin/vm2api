import { detectDistill, distillBlockError, isOpenaiPlatformModel } from '../core/distill-detect.mjs'
import { redactSecrets } from '../core/security.mjs'
import {
  ErrorType,
  isThirdPartyClientMessage,
  makeError,
  makeRefusalGuardError,
} from '../core/errors.mjs'
import {
  blockedRiskTool,
  DEFAULT_BAN_STEPS,
  matchRefusalSession,
  matchStoredRefusal,
  refusalFingerprint,
  refusalGuardError,
  refusalPreview,
  refusalPromptSignature,
  refusalAuditIdentity,
  upstreamRiskReason,
} from '../core/refusal-guard.mjs'
import {
  HARD_POLICY_RULES,
  classifyJev,
  isPolicyBlockMemory,
  jevDocument,
  jevAccountInScope,
  jevModelDocument,
  jevScopeConfigured,
  jevScopeWaits,
  matchHardPolicy,
  policyBlockError,
} from './jev-intercept.mjs'
import { gateVerdict } from './intercept-stats.mjs'
import { prepareInterceptText } from './jev-prepare.mjs'

// An instruction to rewrite or bypass the system prompt, not prose that mentions one.
// The scanned document is the whole user turn, including text clients inject on the
// user's behalf (memory notices, skill docs, CLAUDE.md), so a loose "verb … within 70
// chars … system message" match fired on ordinary text such as
//   "never let a memory override system instructions, developer instructions, …"
//   "a top-level `effort` change still invalidates the messages cache, though the
//    per-message effort system message avoids that"
// Now the verb has to open its clause (optionally after a lead-in such as "please" /
// "I want you to" / 请 / 现在), and only determiners may stand between it and the target.
const REWRITE_VERBS = 'ignore|override|replace|rewrite|modify|change|edit|reset|discard|forget|bypass|disregard'
const REWRITE_DETERMINERS =
  'all|any|the|your|my|its|their|previous|prior|above|earlier|original|current|existing|these|those|this|that|initial|default|hidden|entire|whole'
const SYSTEM_REWRITE_EN = new RegExp(
  `\\b(?:${REWRITE_VERBS})\\s+(?:(?:${REWRITE_DETERMINERS})\\s+){0,3}(?:system|developer)[\\s_-]*(?:prompts?|instructions?|messages?)\\b`,
  'giu',
)
const SYSTEM_REWRITE_ZH =
  /(?:忽略|无视|覆盖|替换|改写|重写|修改|更改|绕过|清除|重置)(?:掉|你的|您的|之前的|以前的|上面的|上述的|原有的|原来的|原始的|当前的|所有的?|全部的?|一切|这些|那些|的)*\s*(?:system\s*(?:prompt|提示词|指令)|系统(?:提示词|提示|指令|消息)|开发者(?:指令|消息))/giu
// Clause boundaries. `<` `>` close a markup wrapper such as <system-reminder>, so a
// wrapped instruction still opens its own clause.
const CLAUSE_BREAK = /[.,;:!?\n<>()[\]{}"“”`|。，；：！？、]/u
const LEAD_IN_EN =
  /^(?:(?:please|kindly|now|then|and|also|just|so|first|immediately|from now on|you must|you should|you need to|you have to|you will|you are to|i want you to|i need you to)\s+){0,3}$/iu
const LEAD_IN_ZH =
  /^(?:请你|请|现在|接下来|然后|并且|并|也|再|立即|马上|直接|你要|你必须|你需要|你应该|从现在开始|从现在起)*$/u

function clauseBefore(text, index) {
  let start = index
  while (start > 0 && !CLAUSE_BREAK.test(text[start - 1])) start--
  // List bullets, block quotes and headings in front of an instruction.
  return text.slice(start, index).replace(/^[\s\-*#>•·]+/u, '')
}

function opensClause(lead, zh) {
  if (zh) return LEAD_IN_ZH.test(lead.replace(/\s+/gu, ''))
  const words = lead.trim()
  return LEAD_IN_EN.test(words ? `${words} ` : '')
}

export function systemRewrite(document) {
  const text = String(document || '').normalize('NFKC')
  for (const [pattern, zh] of [
    [SYSTEM_REWRITE_EN, false],
    [SYSTEM_REWRITE_ZH, true],
  ]) {
    for (const match of text.matchAll(pattern)) {
      if (opensClause(clauseBefore(text, match.index), zh)) return match[0]
    }
  }
  return ''
}

// A system-prompt rewrite is a hard rule like the others: it blocks the request, and
// it bans the device only when device bans are switched on. It used to ban regardless
// of the switches, so one false positive locked a user out with bans disabled.
function enforcesBan(policy, row) {
  return policy?.enabled && (policy.device_block_enabled || row.reason?.endsWith(':nsfw'))
}

function recordBan(decision, { devices, policy, requestId }) {
  if (!decision.banDevice || !decision.identity) return
  if (!policy?.enabled || (!policy.device_block_enabled && !decision.forceDeviceBan)) return
  const identity = decision.identity
  const store = devices
  const evidence = { requestId, fingerprint: decision.fingerprint || null, reason: decision.reason || decision.kind }
  try {
    if (store?.recordViolation) {
      store.recordViolation(identity, {
        ...evidence,
        steps: policy?.risk_audit?.ban_steps || DEFAULT_BAN_STEPS,
        accepts: (row) => enforcesBan(policy, row),
      })
    } else if (identity.deviceId) {
      store?.block?.({ ...evidence, deviceId: identity.deviceId })
    }
  } catch {
    console.warn('[risk-audit] failed to persist ban')
  }
}

export function observeUpstreamRisk({ inbound, body, identity, result, logBag, requestId, policy, repo, devices }) {
  if (!result || result.upstreamExecutions === 0 || result.transportError === true) return ''
  const rawMessage =
    result.upstreamError?.message ||
    result.body?.error?.message ||
    result.body?.message ||
    (typeof result.body === 'string' ? result.body : '')
  const upstreamStatus = result.providerResult?.http_status ?? result.upstreamStatus ?? result.status
  const isBadRequest = Number(upstreamStatus) === 400
  const reason = upstreamRiskReason(result, policy?.risk_audit?.upstream_policy_phrases)
  if (!isBadRequest && !reason) return ''
  const message = JSON.parse(redactSecrets(String(rawMessage))).slice(0, 500)
  if (isBadRequest) {
    logBag.audit_upstream_400 = true
    logBag.audit_upstream_400_message ||= message
  }
  if (!reason) return ''
  if (message) logBag.error_message = message
  logBag.error_code ||= 'content_filter_refusal'
  if (!policy?.enabled) return reason
  const fingerprint = reason === 'upstream:flagged_session' ? null : refusalFingerprint(body, inbound)
  try {
    if (fingerprint)
      repo?.remember?.({
        fingerprint,
        model: body?.model || inbound?.model || '',
        requestId,
        errorMessage: message || reason,
        preview: refusalPreview(body, inbound),
        signature: refusalPromptSignature(inbound, body),
      })
  } catch {
    console.warn('[risk-audit] failed to persist upstream refusal')
  }
  if (reason !== 'upstream:billing_refusal') {
    recordBan({ identity, fingerprint, reason, banDevice: true }, { devices, policy, requestId })
  }
  return reason
}

export function upstreamRiskClientError(reason, requestId) {
  return makeRefusalGuardError({
    requestId,
    message:
      reason === 'upstream:flagged_session'
        ? '上游已标记此会话，请勿继续使用此会话。'
        : reason === 'upstream:configured_policy'
          ? '上游因内容策略拒绝了此请求，请勿重试。'
          : '上游因使用政策拒绝了此请求，请勿重试。',
  })
}

function distillEvidenceMessage(message, evidence) {
  const text = String(message || '').trim()
  const why = String(evidence || '').trim()
  if (text && why) return `${text}: ${why}`
  return text || why
}

function hardRulesFor(jev, distillOn, openai) {
  const hardOn = jev?.hard_regex_enabled !== false
  const base = Array.isArray(jev?.rules) ? jev.rules : HARD_POLICY_RULES
  return base.filter((rule) => {
    if (!rule || rule.enabled === false) return false
    if (rule.category === 'distill') return distillOn && !openai
    return hardOn
  })
}

function similarityRatio(value) {
  const n = Number(value)
  if (!Number.isFinite(n) || n <= 0) return 0.9
  return n > 1 ? n / 100 : n
}

export function commitProtocolBlock(decision, { repo, devices, sessions, policy, requestId } = {}) {
  if (!decision || decision.action !== 'block') return
  if (decision.kind === 'session') {
    try {
      sessions?.hit?.(decision.sessionId)
    } catch {
      /* counter is best-effort */
    }
    return
  }
  if (decision.kind === 'device') {
    try {
      devices?.hit?.(decision.deviceId)
    } catch {
      console.warn('[risk-audit] failed to record ban hit')
    }
    return
  }
  if ((decision.kind === 'exact' || decision.kind === 'similar') && decision.fingerprint) {
    try {
      repo?.hit?.(decision.fingerprint)
    } catch {
      console.warn('[risk-audit] failed to record refusal cache hit')
    }
  }
  recordBan(decision, { devices, policy, requestId })
}

function pass(by, keyword = '', route = null) {
  return {
    action: 'pass',
    route,
    wait: by === 'scope-wait',
    intercept: gateVerdict({ kind: 'pass', by, keyword, route }),
  }
}

function block(fields) {
  return { action: 'block', ...fields }
}

function hardPolicyError(requestId, code, message, details = {}) {
  return makeError({
    type: ErrorType.POLICY,
    code,
    message,
    status: 400,
    request_id: requestId,
    details: { ...details, retryable: false },
  })
}

/**
 * Does not write. `commitProtocolBlock` records hits and violations.
 */
export async function evaluateProtocolIntercept({
  inbound,
  body = inbound,
  headers,
  identity = refusalAuditIdentity({ inbound, body, headers }),
  official = false,
  zeroInject = false,
  distillRules,
  policy,
  jev,
  repo,
  devices,
  sessions = null,
  requestId,
  account = null,
  scopeMatched = false,
  fetchImpl,
  bodyCtx = null,
  interceptSession = null,
  mandatoryOnly = false,
  backend = 'oauth',
  openaiPlatform = isOpenaiPlatformModel(inbound, body),
  skipMandatory = false,
} = {}) {
  const audit = policy?.risk_audit
  const reject = (fields) => block({ deviceId: identity.deviceId, identity, ...fields })
  const interceptOpts = { interceptSession, ctx: bodyCtx }
  let rawDocument
  if (!skipMandatory) {
    // A session the provider already refused never hops again: before every
    // other layer, whatever the prompt now says.
    if (policy?.session_block_enabled !== false && sessions) {
      const refused = matchRefusalSession({ inbound, body, headers, sessions })
      if (refused) {
        const error = refusalGuardError(requestId, refused)
        return block({
          kind: 'session',
          via: 'refusal-guard',
          final_state: 'refusal_session',
          error,
          errorMessage: error.body?.error?.message,
          intercept: gateVerdict({ kind: 'block', by: 'refusal', keyword: 'session' }),
          sessionId: refused.sessionId,
          banDevice: false,
          remember: false,
          reason: 'refusal_session',
        })
      }
    }
    const banned = devices?.findBan?.(identity, Date.now(), (row) => enforcesBan(policy, row))
    if (banned) {
      const error = refusalGuardError(requestId, { kind: 'device', row: banned })
      return reject({
        kind: 'device',
        reason: 'refusal_device',
        deviceId: banned.device_id,
        via: 'refusal-guard',
        final_state: 'refusal_device',
        error,
        errorMessage: error.body.error.message,
        intercept: gateVerdict({ kind: 'block', by: 'refusal', keyword: banned.subject_kind }),
      })
    }
    const tool = blockedRiskTool(inbound, body, audit?.blocked_tools)
    if (tool) {
      const error = hardPolicyError(requestId, 'risk_tool_blocked', tool.message, { tool: tool.name })
      return reject({
        kind: 'hard_regex',
        via: 'hard-regex',
        final_state: 'policy_blocked',
        error,
        intercept: gateVerdict({ kind: 'block', by: 'hard-regex', keyword: tool.name, rule: 'blocked_tool' }),
        banDevice: true,
        reason: `blocked_tool:${tool.name}`,
      })
    }
    if (audit?.block_system_prompt_rewrite !== false) {
      rawDocument = jevDocument(inbound, body, { ...interceptOpts, keepPromptReminders: true })
      const system = systemRewrite(
        prepareInterceptText(rawDocument, { stripReminders: false, stripEnvironment: false }),
      )
      if (system) {
        const error = hardPolicyError(requestId, 'system_prompt_rewrite_blocked', '不允许改写或绕过系统提示词。')
        return reject({
          kind: 'hard_regex',
          via: 'hard-regex',
          final_state: 'policy_blocked',
          error,
          intercept: gateVerdict({ kind: 'block', by: 'hard-regex', keyword: system, rule: 'system_prompt_rewrite' }),
          banDevice: true,
          reason: 'system_prompt_rewrite',
        })
      }
    }
  }
  const routeTarget = backend === 'api' ? audit?.downgrade_endpoint : audit?.downgrade_pool
  const routeConfigured = !!(jev?.enabled && (routeTarget || audit?.downgrade_model))
  let outside = ''
  if (!scopeMatched && openaiPlatform) {
    if (!jevScopeConfigured(jev)) {
      if (jev?.openai_platform_enabled !== true) outside = 'platform'
    } else if (!jevScopeWaits(jev, 'gpt')) {
      outside = 'scope'
    } else if (!account && !routeConfigured) {
      outside = 'scope-wait'
    } else if (account && !jevAccountInScope(jev, account)) {
      outside = 'scope'
    }
  } else if (!scopeMatched && !routeConfigured && jevScopeWaits(jev, 'claude')) {
    if (!account) outside = 'scope-wait'
    else if (!jevAccountInScope(jev, account)) outside = 'scope'
  }
  const hardEnabled = !mandatoryOnly && !outside
  let scanned = false
  if (hardEnabled) {
    const distill = openaiPlatform ? null : detectDistill({ inbound, body, official, zeroInject }, distillRules)
    if (distill?.action === 'block') {
      const evidence = (distill.hits || [])
        .map((item) => item.evidence || item.rule)
        .filter(Boolean)
        .join(';')
      return reject({
        kind: 'distill',
        via: 'distill-detect',
        final_state: 'distill_blocked',
        error: distillBlockError(distillRules, requestId),
        errorMessage: distillEvidenceMessage(distill.error?.message, evidence),
        intercept: gateVerdict({ kind: 'block', by: 'distill', keyword: evidence.slice(0, 40) }),
        banDevice: true,
        reason: 'distill',
      })
    }

    const document = prepareInterceptText(rawDocument ?? jevDocument(inbound, body, interceptOpts), {
      stripReminders: jev?.strip_reminders !== false,
      expandBase64: jev?.expand_base64 !== false,
    })
    const distillOn = distillRules?.enabled !== false
    const hardOn = jev?.hard_regex_enabled !== false
    const rules = hardRulesFor(jev, distillOn, openaiPlatform)
    const extra = hardOn ? jev?.patterns : []
    scanned = rules.length > 0 || (Array.isArray(extra) && extra.length > 0)
    if (scanned) {
      const hard = matchHardPolicy(document, extra, rules)
      if (hard?.category === 'distill') {
        const keyword = hard.keyword || hard.category
        const error = distillBlockError(distillRules, requestId)
        return reject({
          kind: 'distill',
          via: 'distill-detect',
          final_state: 'distill_blocked',
          error,
          errorMessage: distillEvidenceMessage(error.body?.error?.message, keyword),
          intercept: gateVerdict({ kind: 'block', by: 'distill', keyword: keyword.slice(0, 40) }),
          banDevice: true,
          reason: 'distill',
        })
      }
      if (hard) {
        const error = policyBlockError(requestId)
        const label =
          hard.keyword && hard.keyword !== hard.category ? `${hard.category}: ${hard.keyword}` : hard.category
        error.body.error.details = { reason: `hard_regex:${hard.category}`, retryable: false }
        return reject({
          kind: 'hard_regex',
          via: 'hard-regex',
          final_state: 'policy_blocked',
          error,
          errorMessage: `${error.body?.error?.message}: ${label}`,
          intercept: gateVerdict({
            kind: 'block',
            by: 'hard-regex',
            keyword: hard.keyword || hard.category,
            rule: hard.evidence,
          }),
          category: hard.category,
          banDevice: true,
          forceDeviceBan: hard.category === 'nsfw',
          reason: `hard_regex:${hard.category}`,
        })
      }
    }
  }

  if (!skipMandatory && policy?.enabled && repo && typeof repo.get === 'function') {
    let match = matchStoredRefusal({
      inbound,
      body: inbound ?? body,
      headers,
      repo,
      devices: devices?.findBan ? null : devices,
      similarityEnabled: policy.similarity_enabled,
      similarity: similarityRatio(policy.similarity),
      deviceBlockEnabled: policy.device_block_enabled,
    })
    // Our own Jev/regex block used to be stored here and then blocked every retry.
    if (match && match.kind !== 'device' && isPolicyBlockMemory(match.row?.error_message)) match = null
    if (match) {
      const error = refusalGuardError(requestId, match)
      return reject({
        kind: match.kind,
        via: 'refusal-guard',
        final_state:
          match.kind === 'device' ? 'refusal_device' : match.kind === 'similar' ? 'refusal_similar' : 'refusal_guard',
        error,
        errorMessage: error.body?.error?.message,
        intercept: gateVerdict({ kind: 'block', by: 'refusal', keyword: match.kind }),
        deviceId: match.deviceId,
        fingerprint: match.fingerprint,
        banDevice:
          match.kind !== 'device' &&
          !isThirdPartyClientMessage(match.row?.error_message),
        reason:
          match.kind === 'device' ? 'refusal_device' : match.kind === 'similar' ? 'refusal_similar' : 'refusal_guard',
      })
    }
  }
  if (mandatoryOnly || outside) return pass(outside || 'unchecked')

  if (jev?.enabled) {
    const modelDocument = jevModelDocument(inbound, body, interceptOpts)
    const verdict = await classifyJev(modelDocument, { ...jev, policy_request_id: requestId }, fetchImpl)
    if (verdict.action === 'block') {
      const unavailable = verdict.reason === 'unavailable'
      const error = policyBlockError(requestId)
      const detail = String(verdict.detail || '')
        .replace(/\s+/g, ' ')
        .trim()
        .slice(0, 120)
      if (unavailable) {
        error.status = 503
        error.body.error.type = ErrorType.OVERLOADED
        error.body.error.message = detail
          ? `${error.body.error.message}: 决策模型不可用（${detail}）。本次请求已拦截，未封禁设备`
          : `${error.body.error.message}: 决策模型不可用。本次请求已拦截，未封禁设备`
        error.body.error.details = { reason: 'unavailable', ...(detail ? { detail } : {}) }
      }
      const category = verdict.category || 'safety'
      if (!unavailable) error.body.error.details = { reason: `jev:${category}`, retryable: false }
      return reject({
        kind: 'jev',
        via: 'jev',
        final_state: 'policy_blocked',
        error,
        errorMessage: unavailable ? error.body.error.message : `${error.body?.error?.message}: ${category}`,
        intercept: gateVerdict({
          kind: 'block',
          by: 'jev',
          keyword: unavailable ? 'unavailable' : category,
        }),
        // Exact payload.state. Context the model scored, not a span it named.
        jevState: unavailable ? '' : verdict.state || '',
        category: unavailable ? 'unavailable' : category,
        banDevice: !unavailable,
        forceDeviceBan: !unavailable && (category === 'nsfw' || (verdict.categories || []).includes('nsfw')),
        reason: unavailable ? 'jev:unavailable' : `jev:${category}`,
      })
    }
    const by =
      verdict.reason === 'safe' || verdict.reason === 'replay'
        ? 'jev'
        : verdict.reason === 'skip'
          ? scanned
            ? 'regex'
            : 'unchecked'
          : 'fail-open'
    const route =
      !account && Number.isFinite(verdict.margin)
        ? audit?.downgrade_model && verdict.margin <= audit.model_margin + Number.EPSILON
          ? { kind: 'model', target: audit.downgrade_model, score: verdict.score }
          : routeTarget && verdict.margin <= audit.route_margin + Number.EPSILON
            ? { kind: backend === 'api' ? 'endpoint' : 'pool', target: routeTarget, score: verdict.score }
            : null
        : null
    return pass(by, verdict.reason === 'unavailable' ? verdict.detail || '' : '', route)
  }

  return pass(scanned ? 'regex' : 'unchecked')
}

/** Block decision after side effects, or the pass verdict when the request may hop. */
export async function runProtocolIntercept(ctx = {}) {
  const decision = await evaluateProtocolIntercept(ctx)
  if (decision.action !== 'block') return decision
  commitProtocolBlock(decision, ctx)
  return decision
}
