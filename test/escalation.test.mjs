import assert from 'node:assert/strict'
import { mkdtempSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { before, test } from 'node:test'
import { run } from '../demo/run.mjs'

let lab
before(() => { lab = run(mkdtempSync(join(tmpdir(), 'iam-lanternfish-test-')), {}, 'acme-lab') })
const rules = (name) => lab.findings.filter((f) => f.principal.endsWith(`/${name}`)).map((f) => f.rule).sort()
const evidence = (name, rule) => lab.findings.find((f) => f.principal.endsWith(`/${name}`) && f.rule === rule)?.evidence?.ko

test('관리자가 될 수 있는 권한은 대상을 ARN으로 적어도 걸린다', () => {
  assert.deepEqual(rules('all-role-arn'), ['power-escalate'])
  assert.deepEqual(rules('login-profile'), ['power-escalate'])
  assert.deepEqual(rules('group-policy'), ['power-escalate'])
  assert.deepEqual(rules('set-default-version'), ['power-escalate'])
  assert.deepEqual(rules('pass-all-but-bucket'), ['path-admin', 'power-passrole'])
  assert.deepEqual(rules('all-secret-arn'), ['power-secrets'])
  assert.deepEqual(rules('parameter-history'), ['power-secrets']) // 응답에 파라미터 값이 들어 있다
})

test('대상이 하나뿐이어도 자기 자신이나 넘어갈 수 있는 주체를 바꾸면 걸린다', () => {
  assert.equal(evidence('edits-self', 'power-raise'), 'iam:PutRolePolicy: 자기 자신')
  assert.equal(evidence('edits-next', 'power-raise'), 'iam:AttachRolePolicy: next')
  assert.equal(evidence('dev.lee', 'power-raise'), 'iam:CreatePolicyVersion: 자기 자신')
  assert.equal(evidence('self-attach', 'power-raise'), 'iam:AttachUserPolicy: 자기 자신')
  assert.equal(evidence('join-admins', 'power-raise'), 'iam:AddUserToGroup: 자기 자신')
  assert.equal(evidence('join-user-admins', 'power-raise'), 'iam:AddUserToGroup: 자기 자신')
  assert.equal(evidence('drops-boundary', 'power-raise'), 'iam:PutRolePolicy: 자기 자신')
  // 경계가 허용하는 일은 자기 정책에 적어 넣을 수 있으므로, 경계를 떼는 권한이 경계에 있으면 막지 못한다
  assert.equal(evidence('capped', 'power-raise'), 'iam:PutRolePolicy: 자기 자신')
  assert.equal(evidence('unlocks-itself', 'power-raise'), 'iam:DeleteRolePermissionsBoundary: 자기 자신')
  assert.equal(evidence('rewrites-boundary', 'power-raise'), 'iam:CreatePolicyVersion: 자기 자신')
  assert.match(evidence('makes-role', 'power-raise'), /^iam:CreateRole/)
  assert.equal(evidence('takes-admin-user', 'path-admin'), '1단계')
  assert.equal(evidence('retrusts-admin', 'path-admin'), '1단계')
})

test('조건이 붙은 관리자 권한은 조건이 맞을 때 관리자로 나온다', () => {
  assert.equal(evidence('mfa-admin', 'power-admin-cond'), '조건: aws:MultiFactorAuthPresent')
  assert.match(evidence('mfa-deny-admin', 'power-admin-cond'), /multifactorauthpresent/i)
  assert.equal(evidence('region-iam', 'power-admin-cond'), '조건: aws:RequestedRegion')
  assert.equal(evidence('rolls-back', 'power-admin-cond'), 'iam:SetDefaultPolicyVersion: 자기 자신')
  assert.equal(evidence('join-mfa-admins', 'power-admin-cond'), 'iam:AddUserToGroup: 자기 자신')
  assert.equal(evidence('assumes-mfa-admin', 'path-admin'), '1단계, 조건이 맞을 때')
  for (const name of ['mfa-admin', 'mfa-deny-admin']) assert.ok(!rules(name).includes('power-admin'), name)
})

test('관리자로 이어지지 않는 권한은 걸리지 않는다', () => {
  for (const name of ['edits-one-other', 'unrelated', 'one-secret', 'other-account-roles', 'all-but-roles', 'denied-roles', 'remakes-existing',
    'nothing-to-roll-back', 'join-readers', 'self-service', 'really-capped', 'makes-role-denied', 'makes-role-elsewhere']) assert.deepEqual(rules(name), [], name)
  // 경계를 떼도 관리자 권한이 없거나, 관리자 권한이 있어도 경계를 뗄 수 없다
  for (const name of ['unlocks-nothing', 'capped-admin']) assert.ok(!rules(name).some((r) => /admin|raise|escalate/.test(r)), name)
})
