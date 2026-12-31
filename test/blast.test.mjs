import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { before, test } from 'node:test'
import { run } from '../demo/run.mjs'

const read = (env = {}, profiles = 'acme-reach') => JSON.parse(readFileSync(join(run(mkdtempSync(join(tmpdir(), 'iam-lanternfish-test-')), env, profiles).dir, 'map.json'), 'utf8'))
let map
before(() => { map = read() })
const who = (name, from = map) => from.principals.find((p) => p.name === name)
const group = (name, key, from = map) => who(name, from).blast.find((b) => b.group === key)
const answers = (name, from = map) => who(name, from).blast.map((b) => b.how)
const hops = (name) => map.hops.filter((h) => h.how === 'compute' && h.from.endsWith(`/${name}`)).map((h) => [h.action, h.to.split('/').at(-1), h.conditional])

test('돌고 있는 컴퓨트에 들어가 그 Role을 얻는 길을 찾는다', () => {
  assert.deepEqual(hops('sends-command'), [['ssm:SendCommand', 'server-admin', true]]) // SSM 에이전트를 확인하지 않아 조건부
  assert.deepEqual(hops('sends-other-documents'), [['ssm:SendCommand', 'server-admin', true]]) // 문서 하나를 막아도 다른 문서로 된다
  assert.deepEqual(hops('opens-session'), [['ssm:StartSession', 'server-admin', true]])
  assert.deepEqual(hops('changes-code'), [['lambda:UpdateFunctionCode', 'function-admin', true]]) // 직접 실행하지 못하면 조건부
  assert.deepEqual(hops('changes-and-runs-code'), [['lambda:UpdateFunctionCode', 'function-admin', false]])
  assert.deepEqual(hops('enters-task'), [['ecs:ExecuteCommand', 'task-admin', true]]) // 실행 역할(pull-image)은 얻지 못한다
  assert.deepEqual(hops('connects-by-key'), [['ec2-instance-connect:SendSSHPublicKey', 'server-admin', true]])
  assert.deepEqual(hops('changes-user-data'), [['ec2:ModifyInstanceAttribute', 'server-admin', true]])
  assert.deepEqual(hops('deploys'), [['codedeploy:CreateDeployment', 'server-admin', true]])
  assert.equal(map.findings.find((f) => f.id.startsWith('path-admin|') && f.principal.endsWith('/changes-and-runs-code')).evidence.ko, '1단계')
  assert.equal(map.findings.find((f) => f.id.startsWith('path-admin|') && f.principal.endsWith('/changes-code')).evidence.ko, '1단계, 조건이 맞을 때')
})

test('그 컴퓨트에 닿지 않는 권한은 길이 아니다', () => {
  for (const name of ['sends-no-document', 'sends-elsewhere', 'changes-other-code', 'connects-elsewhere', 'changes-other-user-data', 'redeploys', 'deploy-denied', 'makes-change-set', 'passes-web-elsewhere', 'nothing']) {
    assert.deepEqual(hops(name), [], name)
    assert.equal(group(name, 'move').how, 'no', name)
  }
})

test('고른 주체마다 다섯 묶음이 가능·조건부·불가로 나온다', () => {
  assert.deepEqual(who('nothing').blast.map((b) => b.group), ['data', 'move', 'stay', 'hide', 'destroy'])
  assert.deepEqual(answers('nothing'), ['no', 'no', 'no', 'no', 'no'])
  assert.deepEqual(answers('server-admin'), ['yes', 'yes', 'yes', 'yes', 'yes'])
  assert.deepEqual(answers('hides-if-mfa'), ['no', 'no', 'no', 'cond', 'no'])
  assert.deepEqual(answers('shares-snapshots'), ['yes', 'no', 'no', 'no', 'no'])
})

test('대상이 좁은 권한은 불가가 아니라 일부 대상만으로 나온다', () => {
  assert.deepEqual(group('deletes-one-bucket', 'destroy'), { group: 'destroy', how: 'yes', items: [{ what: 's3:DeleteObject', how: 'yes', narrow: true }] })
  assert.deepEqual(group('own-key', 'stay').items, [{ what: 'iam:CreateAccessKey', how: 'yes', narrow: true }])
  assert.equal(group('delete-denied', 'destroy').how, 'no')
  // logs-1만 막았으므로 logs-2는 지울 수 있다
  assert.equal(group('one-log-denied', 'destroy').how, 'yes')
})

test('정책 변수가 든 대상은 값을 모르므로 조건부이고, Role에는 사용자 이름이 없다', () => {
  assert.equal(group('deletes-by-tag', 'destroy').how, 'cond')
  assert.equal(group('role-own-key', 'stay').how, 'no')
})

test('KMS 키 삭제는 키 정책도 허용해야 하므로 조건부다', () => {
  assert.deepEqual(group('deletes-keys', 'destroy').items, [{ what: 'kms:ScheduleKeyDeletion', how: 'cond' }])
})

test('읽지 못한 것에 달려 있으면 불가가 아니라 모름이다', () => {
  assert.deepEqual(group('enters-unread-account', 'move').items, [{ what: 'blast.away', account: '888877776666', how: 'unknown' }])
  // 점검하려던 계정을 못 읽었으면 계정 번호를 정하지 않은 assume은 모른다
  assert.equal(group('enters-any-account', 'move').how, 'no')
  assert.equal(group('enters-any-account', 'move', read({ DEMO_EXPIRED: 'acme-shared' }, 'acme-reach,acme-shared')).how, 'unknown')
  const noServers = read({ DEMO_DENY: 'ec2' })
  assert.deepEqual(['sends-command', 'changes-code', 'nothing'].map((n) => group(n, 'move', noServers).how), ['unknown', 'cond', 'no'])
  const noConfig = read({ DEMO_DENY: 'configservice' })
  assert.deepEqual(['sends-command', 'changes-code', 'enters-task'].map((n) => group(n, 'move', noConfig).how), ['cond', 'unknown', 'unknown'])
  const noLambda = read({ DEMO_RECORDING: JSON.stringify({ allSupported: false, resourceTypes: ['AWS::ECS::TaskDefinition'] }) })
  assert.equal(group('changes-other-code', 'move', noLambda).how, 'unknown')
  // 정책 내용을 못 읽은 Role은 다섯 묶음 모두 모른다
  assert.deepEqual(answers('file-reader', read({ DEMO_LOST: 'AmazonS3ReadOnlyAccess' })), ['unknown', 'unknown', 'unknown', 'unknown', 'unknown'])
})
