// 정해진 시간에 자동으로 돌리기: 종료 코드(--fail-on)와 summary.md
import assert from 'node:assert/strict'
import { existsSync, mkdtempSync, readFileSync, readdirSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { fakeAws, start } from '../demo/run.mjs'

const temp = () => mkdtempSync(join(tmpdir(), 'lantern-schedule-'))
const check = (failOn, { out = temp(), profiles = 'acme-quiet', env = {}, lang = 'ko' } = {}) => {
  const r = start(['--profiles', profiles, '--regions', 'ap-northeast-2', '--out', out, '--lang', lang, ...(failOn ? ['--fail-on', failOn] : [])], fakeAws(env))
  const dir = readdirSync(out).sort().at(-1)
  const read = (name) => existsSync(join(out, dir, name)) ? readFileSync(join(out, dir, name), 'utf8') : ''
  return { ...r, out, dir: join(out, dir), summary: read('summary.md'), findings: JSON.parse(read('findings.json') || 'null') }
}

test('위험 없음은 0, 조회 실패는 3, 위험이 있으면 2로 끝난다', () => {
  const quiet = check('high')
  assert.equal(quiet.status, 0, quiet.stdout + quiet.stderr)
  assert.deepEqual(quiet.findings.notRead, [])
  const unread = check('high', { env: { DEMO_DENY: 'describe-instances' } })
  assert.equal(unread.status, 3)
  assert.match(unread.stdout, /통과로 보지 않음 \(종료 코드 3\)/)
  // 여러 계정 가운데 하나만 못 읽어도 통과가 아니다
  assert.equal(check('high', { profiles: 'acme-quiet,acme-shared', env: { DEMO_EXPIRED: 'acme-shared' } }).status, 3)
  assert.equal(check('high', { profiles: 'acme-prod' }).status, 2)
  // 위험도 있고 못 읽은 것도 있으면 찾은 위험이 먼저다
  assert.equal(check('high', { profiles: 'acme-prod', env: { DEMO_DENY: 'describe-instances' } }).status, 2)
})
test('적은 위험도보다 낮은 것만 있으면 통과다', () => {
  const only = (failOn) => check(failOn, { env: { DEMO_QUIET: 'medium' } }).status
  assert.deepEqual([only('high'), only('medium'), only('low')], [0, 2, 2])
})
test('--fail-on을 주지 않으면 위험이 있어도 전처럼 0으로 끝난다', () => {
  assert.equal(check('', { profiles: 'acme-prod' }).status, 0)
})
test('점검을 돌리지 못하거나 값이 잘못되면 1로 끝난다', () => {
  assert.equal(check('high', { env: { DEMO_EXPIRED: 'acme-quiet' } }).status, 1)
  for (const wrong of ['critical', 'new', 'new-', 'HIGH']) assert.equal(start(['--fail-on', wrong]).status, 1, wrong)
  assert.match(start(['--fail-on', 'critical']).stderr, /값이 잘못된 옵션: --fail-on critical/)
})
test('new-high는 지난 점검에 없던 것만 본다', () => {
  const out = temp(), env = { DEMO_DENY: 'nothing' }
  const first = check('new-high', { out, env: { ...env, DEMO_STEP: '1' }, profiles: 'acme-prod' })
  // 비교할 것이 없으면 통과시키지 않는다
  assert.equal(first.status, 2)
  assert.match(first.stdout, /모두 새 위험으로 봄/)
  const same = check('new-high', { out, env: { ...env, DEMO_STEP: '1' }, profiles: 'acme-prod' })
  assert.equal(same.status, 0, same.stdout)
  // 그 사이에 partner-support가 생겼다
  assert.equal(check('new-high', { out, profiles: 'acme-prod' }).status, 2)
  // 지난번에 없던 계정의 위험도 새 위험이다
  assert.equal(check('new-high', { out, profiles: 'acme-prod,acme-lab' }).status, 2)
})
test('지난번에도 있었지만 더 위험해진 것은 새 위험이다', () => {
  const out = temp(), first = check('', { out, profiles: 'acme-prod' })
  const before = { ...first.findings, findings: first.findings.findings.map((f) => ({ ...f, severity: 'medium' })) }
  writeFileSync(join(first.dir, 'findings.json'), JSON.stringify(before))
  const second = check('new-high', { out, profiles: 'acme-prod' })
  assert.deepEqual([second.status, second.findings.changes.added], [2, []])
})
test('summary.md에는 짧은 요약만 있고 계정 번호와 키 ID가 없다', () => {
  const out = temp()
  check('', { out, profiles: 'acme-prod,acme-shared', env: { DEMO_STEP: '1' } })
  const { summary, findings } = check('', { out, profiles: 'acme-prod,acme-shared', env: { DEMO_DENY: 'cloudtrail' } })
  assert.match(summary, /## 신규 \(6\)[^#]*partner-support \(acme-prod …3333\)/)
  assert.match(summary, /## 해소 \(2\)[^#]*temp-debug/)
  assert.match(summary, /## 조회 실패 \(\d+\)[^#]*AssumeRole/)
  assert.equal(summary.split('## 가장 급한 것')[1].match(/^- /gm).length, 5)
  assert.ok(findings.findings.length > 5)
  assert.doesNotMatch(summary, /\d{12}|DEMOACCESSKEY|arn:aws/)
  assert.match(check('', { lang: 'en' }).summary, /^# IAM check summary[\s\S]*## Most urgent \(0\)\n\nNone/)
})
