import assert from 'node:assert/strict'
import { mkdtempSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { before, test } from 'node:test'
import { run } from '../demo/run.mjs'

const temp = () => mkdtempSync(join(tmpdir(), 'iam-lanternfish-test-'))
const old = (found) => found.findings.filter((f) => f.rule === 'key-old').map((f) => [f.principal.split('/').at(-1), f.severity, f.evidence.ko.replace(/\d{4}-\d\d-\d\d/, '날짜')])
const missed = (found) => found.notRead.filter((n) => /키/.test(n.what.ko)).map((n) => n.what.ko)
const out = temp()
let lab
before(() => { lab = run(out, {}, 'acme-lab') })

test('90일이 넘은 활성 키만 걸린다', () => {
  // 89일 된 키와 400일 된 비활성 키는 걸리지 않는다
  assert.deepEqual(old(lab).sort(), [['admin.kim', 'medium', '…AAA1, 만든 지 91일 · 사용 기록 없음'], ['join-admins', 'medium', '…CCC1, 만든 지 365일 · 마지막 사용 날짜']])
  assert.deepEqual(missed(lab), [])
})

test('루트 사용자의 키는 즉시 확인이고, 없으면 나오지 않는다', () => {
  const root = (found) => found.findings.filter((f) => f.rule === 'key-root').map((f) => [f.principal, f.severity])
  assert.deepEqual(root(lab), [['arn:aws:iam::222233334444:root', 'high']])
  assert.deepEqual(lab.commands['arn:aws:iam::222233334444:root'], { why: 'root' })
  assert.deepEqual(root(run(temp(), {}, 'acme-prod')), [])
})

test('키를 읽을 권한이 없으면 그 부분만 조회 실패로 나오고 지난 위험이 해소됐다고 하지 않는다', () => {
  const rest = (found) => found.findings.filter((f) => !f.rule.startsWith('key-')).map((f) => f.id)
  const denied = (DEMO_DENY) => run(out, { DEMO_DENY }, 'acme-lab')
  const noKeys = denied('list-access-keys')
  assert.deepEqual([old(noKeys), missed(noKeys), noKeys.changes.resolved], [[], ['액세스 키 (사용자 8명)'], []])
  assert.deepEqual(rest(noKeys), rest(lab))
  lab = run(out, {}, 'acme-lab')
  const noRoot = denied('get-account-summary')
  assert.deepEqual([old(noRoot).length, missed(noRoot), noRoot.changes.resolved], [2, ['루트 사용자 액세스 키'], []])
  // 마지막 사용만 모르면 오래된 키는 그대로 걸린다
  const noUse = denied('get-access-key-last-used')
  assert.deepEqual([old(noUse).map((f) => f[2]), missed(noUse)], [['…AAA1, 만든 지 91일 · 마지막 사용 조회 실패', '…CCC1, 만든 지 365일 · 마지막 사용 조회 실패'], ['액세스 키 마지막 사용일 (사용자 2명)']])
})

test('한 사용자의 키만 볼 수 없으면 나머지는 그대로 읽는다', () => {
  for (const DEMO_KEYS_DENY of ['admin.kim', 'join-admins']) {
    const one = run(temp(), { DEMO_KEYS_DENY }, 'acme-lab')
    assert.deepEqual([old(one).map(([name]) => name), missed(one)], [['admin.kim', 'join-admins'].filter((n) => n !== DEMO_KEYS_DENY), ['액세스 키 (사용자 1명)']])
  }
})

test('키 ID는 명령 밖에서 뒤 네 자리만 나온다', () => {
  const { commands, ...rest } = run(temp(), { DEMO_KEYS_DIE: '1' }, 'acme-lab')
  assert.match(JSON.stringify(commands), /DEMOACCESSKEY/)
  assert.doesNotMatch(JSON.stringify(rest), /DEMOACCESSKEY/)
  assert.equal(rest.notRead.find((n) => /마지막 사용일/.test(n.what.ko)).reason.ko, 'aws: 3')
})
