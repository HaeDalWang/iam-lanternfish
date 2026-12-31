import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { before, test } from 'node:test'
import { run } from '../demo/run.mjs'

const read = (profile) => { const r = run(mkdtempSync(join(tmpdir(), 'iam-lanternfish-test-')), {}, profile); return { ...r, map: JSON.parse(readFileSync(join(r.dir, 'map.json'), 'utf8')) } }
let prod, lab
before(() => { prod = read('acme-prod'); lab = read('acme-lab') })
const find = (from, name, rule) => from.findings.find((f) => f.principal.endsWith(`/${name}`) && f.rule === `power-${rule}`)
const files = (from, name) => from.map.principals.find((p) => p.name === name).files

test('읽기 전용 정책 셋이 서로 다르게 나온다', () => {
  assert.match(find(prod, 'support-readonly', 'data').evidence.ko, /^S3 파일, DynamoDB 테이블, SQS 메시지, CloudWatch 로그\. 버킷 정책과 KMS 키 정책이 막는지는 확인하지 않음$/)
  assert.ok(find(prod, 'support-readonly', 'config-secrets'))
  assert.equal(find(prod, 'cost-viewer', 'data'), undefined)
  assert.equal(find(prod, 'cost-viewer', 'config-secrets').evidence.ko, 'Lambda 환경변수, ECS 태스크 정의, EC2 사용자 데이터')
  assert.match(find(prod, 'audit-no-files', 'data').evidence.ko, /^S3 파일\(GetObject만 막혀 있고 버전 지정 다운로드는 가능\), DynamoDB/)
  assert.deepEqual(['support-readonly', 'cost-viewer', 'audit-no-files'].map((n) => files(prod, n)), ['yes', undefined, 'version'])
})

test('SecurityAudit는 설정에 적힌 비밀값만, AmazonS3ReadOnlyAccess는 파일을 전부 읽는다', () => {
  assert.equal(find(lab, 'auditor', 'data'), undefined)
  assert.equal(find(lab, 'auditor', 'config-secrets').evidence.ko, 'Lambda 환경변수, ECS 태스크 정의, EC2 사용자 데이터, CodeBuild 환경변수')
  assert.match(find(lab, 's3-readonly', 'data').evidence.ko, /^S3 파일\./)
  assert.equal(find(lab, 's3-readonly', 'config-secrets'), undefined)
})

test('한 버킷이나 한 테이블만 읽거나 목록만 보면 걸리지 않는다', () => {
  for (const name of ['one-bucket', 'lists-buckets', 'files-all-denied']) for (const rule of ['data', 'config-secrets']) assert.equal(find(lab, name, rule), undefined, name)
  assert.equal(find(prod, 'billing-export', 'data'), undefined)
  assert.equal(files(lab, 'files-all-denied'), undefined)
  // 버킷 하나만 막은 것은 나머지를 전부 읽는 것이다
  assert.equal(files(lab, 'one-bucket-denied'), 'yes')
})

test('조건이 붙은 읽기는 조건이 맞을 때만으로 나온다', () => {
  assert.match(find(lab, 'data-if-mfa', 'data').evidence.ko, /^SQS 메시지 · 조건이 맞을 때만: S3 파일\./)
  assert.equal(files(lab, 'data-if-mfa'), 'cond')
  assert.match(find(lab, 'data-only-if-mfa', 'data').evidence.ko, /^조건이 맞을 때만: DynamoDB 테이블\./)
  // 조건이 맞을 때 관리자라고 이미 알린 것은 되풀이하지 않는다
  assert.equal(find(lab, 'mfa-admin', 'data'), undefined)
  assert.equal(files(lab, 'mfa-admin'), 'cond')
})

test('작업 이름만으로 즉시 확인이 되지 않고, 컴퓨트나 외부에 열려 있으면 한 단계 오른다', () => {
  const severity = (from, name, rule) => find(from, name, rule).severity
  assert.equal(severity(lab, 's3-readonly', 'data'), 'medium')
  assert.equal(severity(lab, 'data-on-server', 'data'), 'high')
  assert.equal(severity(prod, 'partner-support', 'data'), 'high')
  assert.equal(severity(lab, 'data-only-if-mfa', 'data'), 'medium') // 컴퓨트에 붙어 있어도 조건이 있다
  assert.equal(severity(lab, 'auditor', 'config-secrets'), 'low')
  assert.equal(severity(lab, 'settings-on-server', 'config-secrets'), 'medium')
})
