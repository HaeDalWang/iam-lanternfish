import assert from 'node:assert/strict'
import { mkdtempSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { run } from '../demo/run.mjs'

const [LAMBDA, ECS, BUCKET] = ['AWS::Lambda::Function', 'AWS::ECS::TaskDefinition', 'AWS::S3::Bucket']
/** acme-lab은 Lambda와 ECS가 실제로 0개인 계정이다 */
const missed = (recording, env = {}) => run(mkdtempSync(join(tmpdir(), 'iam-lanternfish-test-')), { ...(recording && { DEMO_RECORDING: JSON.stringify(recording) }), ...env }, 'acme-lab').notRead
const names = (notRead) => notRead.map((n) => n.what.ko)
const only = (...resourceTypes) => ({ allSupported: false, resourceTypes, recordingStrategy: { useOnly: 'INCLUSION_BY_RESOURCE_TYPES' } })
const except = (...resourceTypes) => ({ allSupported: false, resourceTypes: [], exclusionByResourceTypes: { resourceTypes }, recordingStrategy: { useOnly: 'EXCLUSION_BY_RESOURCE_TYPES' } })

test('모든 유형을 기록하면 0개여도 조회 실패가 아니다', () => {
  assert.deepEqual(missed({ allSupported: true, resourceTypes: [], recordingStrategy: { useOnly: 'ALL_SUPPORTED_RESOURCE_TYPES' } }), [])
})

test('고른 유형만 기록하면 빠진 유형이 조회 실패로 나온다', () => {
  assert.deepEqual(names(missed(only(BUCKET))), ['Lambda ap-northeast-2', 'ECS ap-northeast-2'])
  assert.deepEqual(names(missed(only(LAMBDA))), ['ECS ap-northeast-2'])
  assert.deepEqual(missed(only(LAMBDA, ECS)), [])
  // recordingStrategy가 생기기 전에 만든 기록기
  assert.deepEqual(names(missed({ allSupported: false, resourceTypes: [ECS] })), ['Lambda ap-northeast-2'])
})

test('일부를 제외하고 기록하면 제외한 유형이 조회 실패로 나온다', () => {
  assert.deepEqual(names(missed(except(LAMBDA))), ['Lambda ap-northeast-2'])
  assert.deepEqual(missed(except(BUCKET)), [])
})

test('기록 대상을 볼 권한이 없으면 확인하지 못했다고 나온다', () => {
  const [miss, ...rest] = missed(undefined, { DEMO_DENY: 'describe-configuration-recorders' })
  assert.deepEqual(rest, [])
  assert.equal(miss.what.ko, 'Lambda·ECS ap-northeast-2')
  assert.match(miss.reason.ko, /기록 대상을 확인하지 못함.*AccessDenied/)
})
