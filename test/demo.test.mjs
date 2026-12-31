import assert from 'node:assert/strict'
import { mkdtempSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { run } from '../demo/run.mjs'

const temp = () => mkdtempSync(join(tmpdir(), 'iam-lanternfish-test-'))
const has = (r, role, rule) => r.findings.find((f) => f.principal.endsWith(`/${role}`) && f.rule === rule)

test('지난 점검과 이번 점검', () => {
  const out = temp()
  const before = run(out, { DEMO_STEP: '1' })
  const now = run(out, { DEMO_STEP: '2' })

  // 빈 Condition({})을 조건부로 보면 위험을 낮게 보여 주게 된다
  assert.ok(has(before, 'temp-debug', 'trust-external'))
  assert.equal(has(before, 'temp-debug', 'trust-external-cond'), undefined)

  // 관리자까지의 경로: 외부 계정에서, 다른 계정에서, 서버에서
  assert.deepEqual(['partner-support', 'ci-runner', 'batch-runner'].map((r) => [has(now, r, 'path-admin')?.severity, has(now, r, 'path-admin')?.evidence.ko]),
    [['high', '1단계'], ['high', '2단계'], ['high', '1단계']])
  assert.equal(has(now, 'data-migration-lambda', 'power-admin').severity, 'high')
  assert.ok(has(now, 'github-deploy', 'trust-github'))
  assert.equal(has(now, 'terraform-cloud', 'trust-github'), undefined)
  assert.ok(has(now, 'monitoring-integration', 'trust-external-cond'))
  assert.equal(has(now, 'log-shipper', 'trust-eks').severity, 'medium')

  // 필요한 것만 허용한 Role은 걸리지 않는다
  for (const role of ['order-api-task', 'thumbnail-lambda', 'log-archive', 'billing-export', 'external-dns', 'payments-api']) assert.ok(!now.findings.some((f) => f.principal.endsWith(`/${role}`)), role)

  assert.ok(now.changes.added.every((id) => id.includes('partner-support')) && now.changes.added.length === 6)
  assert.deepEqual([...new Set(now.changes.resolved.map((f) => f.principal.split('/').at(-1)))], ['temp-debug'])
  assert.deepEqual(now.notRead.map((n) => n.account), ['444455556666'])
})

test('정책 내용을 못 읽으면 안전하다고 하지 않는다', () => {
  const r = run(temp(), { DEMO_LOST: 'PowerUserAccess' })
  assert.equal(has(r, 'partner-support', 'policy-unread')?.severity, 'high')
})
