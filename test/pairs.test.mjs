import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { before, test } from 'node:test'
import { run } from '../demo/run.mjs'

let map
before(() => { map = JSON.parse(readFileSync(join(run(mkdtempSync(join(tmpdir(), 'iam-lanternfish-test-')), {}, 'acme-pairs').dir, 'map.json'), 'utf8')) })
const short = (arn) => arn.split('/').at(-1)
/** 넘길 수 있는 Role: '서비스 Role'. 조건부면 뒤에 ?가 붙는다. */
const passes = (name) => map.hops.filter((h) => h.how === 'pass' && short(h.from) === name).map((h) => `${h.service.replace('.amazonaws.com', '')} ${short(h.to)}${h.conditional ? '?' : ''}`).sort()
const powers = (name) => map.principals.find((p) => p.name === name).powers

test('AmazonECS_FullAccess는 ecsInstanceRole로 시작하는 Role만 EC2에 넘긴다', () => {
  assert.deepEqual(passes('ecs-full'), ['ec2 ecsInstanceRole-admin', 'ecs-tasks task-admin'])
})

test('권한 경계와 Deny는 짝지은 조건에도 그대로 반영된다', () => {
  assert.deepEqual(passes('ecs-full-capped'), ['ecs-tasks task-admin'])
  assert.deepEqual(passes('ecs-full-denied'), ['ec2 ecsInstanceRole-admin'])
})

test('대상마다 조건이 다르면 그 대상에 붙은 조건만 본다', () => {
  assert.deepEqual(passes('passes-right'), ['ec2 server-admin', 'lambda function-admin'])
  assert.deepEqual(passes('passes-crossed'), [])
  assert.deepEqual(passes('passes-both'), ['ec2 ecsInstanceRole-admin', 'ec2 server-admin', 'lambda function-admin'])
})

test('Resource와 NotResource로 나눠 적은 허용을 빠뜨리지 않는다', () => {
  assert.deepEqual(powers('two-halves'), ['escalate'])
  assert.deepEqual(powers('one-half'), [])
})

test('Deny도 대상마다 그 대상에 붙은 조건만 본다', () => {
  assert.deepEqual(passes('denied-crossed'), ['ec2 server-admin', 'lambda function-admin'])
  assert.deepEqual(passes('denied-right'), [])
  assert.deepEqual(powers('deny-beats-condition'), []) // 조건 없는 Deny는 조건이 붙은 허용도 막는다
})

test('되는지 모르면 권한을 버리지 않고 조건부로 남긴다', () => {
  for (const name of ['two-denies', 'same-condition', 'same-exception', 'many-denies']) assert.deepEqual(powers(name), ['admin-cond'], name)
  assert.deepEqual(passes('capped-by-wildcard'), ['ec2 ecsInstanceRole-admin', 'ec2 server-admin'])
})

test('몇 개만 빼고 다 막는 Deny는 그 몇 개를 허용한다', () => {
  assert.deepEqual(passes('only-app-functions'), ['lambda function-admin'])
  assert.deepEqual(powers('only-app-roles'), ['raise'])
  assert.deepEqual(passes('no-functions'), [])
  assert.deepEqual(passes('app-functions-if-mfa'), ['lambda function-admin?'])
})

test('권한 경계와 일부만 겹쳐도 반영한다', () => {
  // 겹치는 대상이 정확히 어디까지인지는 계산하지 않는다
  assert.deepEqual(passes('capped-partly'), ['ec2 ecsInstanceRole-admin?', 'ec2 server-admin?', 'lambda function-admin?'])
  assert.deepEqual(powers('capped-no-roles'), [])
})
