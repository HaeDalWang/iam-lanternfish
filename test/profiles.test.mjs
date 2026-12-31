import assert from 'node:assert/strict'
import { mkdtempSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { before, test } from 'node:test'
import { fakeAws, run, start } from '../demo/run.mjs'

const temp = () => mkdtempSync(join(tmpdir(), 'iam-lanternfish-test-'))
const notes = (text) => text.split('\n').filter((l) => /^(건너뜀|못 읽음)/.test(l))
const same = (found) => ({ counts: found.counts, ids: found.findings.map((f) => f.id), commands: found.commands })
const EXPIRED = (profile) => `못 읽음: ${profile} 계정 전체: 로그인이 만료됨. 다시 로그인: aws sso login --profile ${profile}`
let one
before(() => { one = run(temp(), {}, 'acme-prod') })

test('같은 계정의 프로필은 하나만 읽고 건너뛴 것을 알린다', () => {
  for (const other of ['acme-prod', 'acme-prod-again']) {
    const twice = run(temp(), {}, `acme-prod,${other}`)
    assert.deepEqual(same(twice), same(one))
    assert.equal(twice.accounts.length, 1)
    assert.deepEqual(notes(twice.stdout), [`건너뜀: 프로필 ${other} (계정 111122223333은 프로필 acme-prod로 읽음)`])
    assert.deepEqual(twice.skipped, [{ profile: other, account: '111122223333', used: 'acme-prod' }])
  }
  // 다른 계정은 건너뛰지 않는다
  const two = run(temp(), {}, 'acme-prod,acme-shared')
  assert.deepEqual([two.accounts.length, two.skipped], [2, undefined])
})

test('먼저 적은 프로필이 읽지 못하면 같은 계정의 다음 프로필로 읽는다', () => {
  const next = run(temp(), { DEMO_DENY: 'get-account-authorization-details', DEMO_DENY_PROFILE: 'acme-prod-again' }, 'acme-prod-again,acme-prod')
  assert.deepEqual(same(next), same(one))
  assert.match(notes(next.stdout).join('\n'), /^건너뜀: 프로필 acme-prod-again \(읽지 못해 계정 111122223333은 프로필 acme-prod로 읽음\): .*AccessDenied[^\n]*$/)
  assert.deepEqual(next.notRead, one.notRead)
})

test('하나만 실패하면 나머지는 계속하고 끝에 한 줄로 알린다', () => {
  const rest = run(temp(), { DEMO_EXPIRED: 'acme-shared' }, 'acme-shared,acme-prod')
  assert.deepEqual(rest.accounts.map((a) => a.id), ['111122223333'])
  assert.deepEqual(notes(rest.stdout), [EXPIRED('acme-shared')])
  assert.equal(rest.counts.principals, one.counts.principals)
  // aws가 아무것도 출력하지 않아도 나머지는 계속한다
  const silent = run(temp(), { DEMO_SILENT: 'get-caller-identity', DEMO_DENY_PROFILE: 'acme-shared' }, 'acme-shared,acme-prod')
  assert.deepEqual([silent.accounts.length, notes(silent.stdout).length], [1, 1])
})

test('컴퓨트까지 읽다가 실패하면 다른 프로필로 다시 읽지 않는다', () => {
  // 다시 읽으면 먼저 쌓인 컴퓨트와 기록이 두 번 나온다
  const half = start(['--profiles', 'acme-prod-again,acme-prod', '--out', temp()], fakeAws({ DEMO_SILENT: 'describe-instances', DEMO_DENY_PROFILE: 'acme-prod-again' }))
  assert.equal(half.status, 1)
  assert.match(half.stderr, /^못 읽음: acme-prod-again 계정 전체: .*\n$/)
})

test('전부 실패하면 프로필마다 한 줄씩 알리고 끝난다', () => {
  const none = start(['--profiles', 'acme-prod,acme-shared,acme-prod', '--out', temp()], fakeAws({ DEMO_EXPIRED: 'acme-prod,acme-shared' }))
  assert.equal(none.status, 1)
  assert.deepEqual(none.stderr.trim().split('\n').sort(), [EXPIRED('acme-prod'), EXPIRED('acme-shared')])
  // 로그인은 됐지만 IAM을 못 읽는 경우. 같은 계정이어도 프로필마다 알린다.
  const denied = start(['--profiles', 'acme-prod,acme-prod-again', '--out', temp()], fakeAws({ DEMO_DENY: 'iam' }))
  assert.equal(denied.status, 1)
  assert.deepEqual(denied.stderr.trim().split('\n').map((l) => l.split(' 계정 전체')[0]), ['못 읽음: acme-prod', '못 읽음: acme-prod-again'])
})
