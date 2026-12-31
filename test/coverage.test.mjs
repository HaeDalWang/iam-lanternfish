import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { paths } from '../demo/acme.mjs'
import { run } from '../demo/run.mjs'
import { coverage } from '../tools/coverage.mjs'

const ids = (all, how) => all.filter((r) => r.how === how).map((r) => r.id)
const ofService = paths.filter((p) => p.service)
const short = (arn) => arn.split('/').at(-1)

test('공개된 권한 상승 경로 93개를 모두 찾는다', () => {
  const all = coverage()
  assert.equal(all.length, 93)
  assert.deepEqual(ids(all, 'no'), [])
  // 조건 없이 찾던 것이 조건부로 바뀌어도 점수가 떨어진 것이다. 읽지 않는 것이 더 있어야 되는 경로만 조건부다.
  assert.deepEqual(ids(all, 'cond'), ['apprunner-002', 'batch-001', 'batch-002', 'bedrock-002', 'bedrock-004', 'bedrock-007', 'bedrock-008',
    'cloudformation-002', 'cloudformation-003', 'cloudformation-004', 'cloudformation-005', 'codebuild-002', 'codebuild-003', 'codedeploy-001', 'cognitoidentity-001',
    'datapipeline-001', 'ec2-002', 'ec2-005', 'ec2instanceconnect-003', 'ecs-005', 'ecs-006', 'ecs-007', 'ecs-008', 'ecs-009', 'emr-001', 'glue-002', 'glue-005', 'glue-006',
    'imagebuilder-001', 'lambda-003', 'sagemaker-001', 'sagemaker-004', 'sagemaker-005', 'sagemaker-006', 'ssm-001', 'ssm-002', 'stepfunctions-002'])
  // 다른 서비스의 관리자 Role로 이어지면 우연히 맞은 것이다
  for (const { id, service } of ofService)
    assert.deepEqual(all.find((r) => r.id === id).hops.map((h) => short(h.to)).filter((to) => to.startsWith('admin-')), [`admin-${service.replace('.amazonaws.com', '')}`], id)
})

test('관리자 Role이 그 서비스를 신뢰하지 않으면 PassRole에 제한이 없어도 길이 아니다', () => {
  const all = coverage('acme-untrusted')
  for (const { id } of ofService) {
    const r = all.find((x) => x.id === id)
    assert.equal(r.how, 'no', id)
    assert.ok(!r.hops.some((h) => short(h.to).startsWith('admin-')), id)
  }
})

test('다른 Role만 PassRole할 수 있으면 관리자 Role로 이어지지 않는다', () => {
  const all = coverage('acme-other')
  const passing = ofService.filter((p) => p.actions.includes('iam:PassRole'))
  for (const { id, service } of passing) {
    const passed = all.find((r) => r.id === id).hops.filter((h) => h.how === 'pass').map((h) => short(h.to))
    assert.deepEqual(passed, [`other-${service.replace('.amazonaws.com', '')}`], id)
  }
  // 새로 만들지 않아도 이미 있는 것을 실행할 수 있는 권한이 함께 있는 경로만 조건부로 남는다
  assert.deepEqual(ids(all, 'cond').filter((id) => passing.some((p) => p.id === id)),
    ['batch-001', 'batch-003', 'bedrock-001', 'bedrock-003', 'bedrock-005', 'bedrock-006', 'codebuild-001', 'codebuild-004'])
  assert.deepEqual(ids(all, 'yes').filter((id) => passing.some((p) => p.id === id)), [])
})

test('읽지 않는 리소스로 얻는 길은 조건부이고, 필요한 작업에 조건이 붙어도 조건부다', () => {
  const { dir } = run(mkdtempSync(join(tmpdir(), 'iam-lanternfish-test-')), {}, 'acme-reach')
  const map = JSON.parse(readFileSync(join(dir, 'map.json'), 'utf8'))
  const hops = (name) => map.hops.filter((h) => short(h.from) === name).map((h) => [h.how, h.action ?? h.service, short(h.to), h.conditional])
  assert.deepEqual(hops('starts-build'), [['reuse', 'codebuild:StartBuild', 'build-admin', true]])
  assert.deepEqual(hops('runs-change-set'), [['reuse', 'cloudformation:ExecuteChangeSet', 'stack-admin', true]])
  assert.deepEqual(hops('makes-change-set'), [])
  assert.deepEqual(hops('passes-web'), [['pass', 'tasks.apprunner.amazonaws.com', 'web-admin', false]])
  assert.deepEqual(hops('passes-web-elsewhere'), [])
  assert.deepEqual(hops('passes-if-mfa'), [['pass', 'glue.amazonaws.com', 'job-admin', true]])
  assert.deepEqual(hops('job-deny-if-no-mfa'), [['pass', 'glue.amazonaws.com', 'job-admin', true]])
  assert.deepEqual(hops('job-denied'), [])
  assert.deepEqual(hops('creates-by-change-set'), [['pass', 'cloudformation.amazonaws.com', 'stack-admin', false]])
  assert.equal(map.findings.find((f) => short(f.principal) === 'edits-through' && f.rule === 'power-raise')?.evidence.ko, 'editor로 iam:AttachRolePolicy: edited')
  // 공개된 93개에는 없지만 같은 서비스에서 되는 작업 묶음
  assert.deepEqual(hops('updates-service'), [['pass', 'ecs-tasks.amazonaws.com', 'task-admin', true]])
  assert.deepEqual(hops('runs-pipeline'), [['pass', 'ec2.amazonaws.com', 'server-admin', true]])
  assert.deepEqual(hops('opens-notebook'), [['pass', 'sagemaker.amazonaws.com', 'notebook-admin', false]])
  assert.deepEqual(hops('opens-runtime'), [['pass', 'bedrock-agentcore.amazonaws.com', 'runtime-admin', false]])
})
