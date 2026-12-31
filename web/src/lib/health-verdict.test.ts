import { expect, it } from 'vitest'
import { verdictPrimaryView } from './health-verdict'

it.each([
  ['claude_auth_check_pending', '认证被拒，核验中'],
  ['claude_profile_accepted', '推理被拒，账户信息可读'],
  ['claude_profile_rejected', '推理和账户查询均被拒'],
  ['claude_profile_inconclusive', '认证被拒，待人工核验'],
  ['untrusted upstream message', '认证被拒'],
])('keeps rejected inference unavailable for %s', (message, label) => {
  const view = verdictPrimaryView({
    credential: { kind: 'unknown' },
    path: { kind: 'ok' },
    schedulability: { kind: 'blocked' },
    capacity: [],
    findings: [
      {
        axis: 'credential',
        scope: { kind: 'account' },
        severity: 'temporary',
        code: 'auth_rejected',
        since: 1,
        message,
      },
    ],
  })
  expect(view.availability).toBe('unavailable')
  expect(view.tone.text).toBe(label)
})
