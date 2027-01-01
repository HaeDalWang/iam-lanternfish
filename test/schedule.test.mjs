// 정해진 시간에 자동으로 돌리기: 종료 코드(--fail-on)와 summary.md
import assert from 'node:assert/strict'
import { existsSync, mkdtempSync, readFileSync, readdirSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { fakeAws, start } from '../demo/run.mjs'
import { summaryOf } from '../summary.mjs'

const temp = () => mkdtempSync(join(tmpdir(), 'lantern-schedule-'))
const check = (failOn, { out = temp(), profiles = 'acme-quiet', env = {}, lang = 'ko' } = {}) => {
  const r = start(['--profiles', profiles, '--regions', 'ap-northeast-2', '--out', out, '--lang', lang, ...(failOn ? ['--fail-on', failOn] : [])], fakeAws(env))
  const dir = readdirSync(out).sort().at(-1)
  const read = (name) => existsSync(join(out, dir, name)) ? readFileSync(join(out, dir, name), 'utf8') : ''
  return { ...r, out, dir: join(out, dir), summary: read('summary.md'), findings: JSON.parse(read('findings.json') || 'null') }
}

const QUIET = { high: { DEMO_QUIET: 'high' }, medium: { DEMO_QUIET: 'medium' }, unread: { DEMO_DENY: 'describe-instances' } }
test('위험 없음은 0, 조회 실패는 3, 위험이 있으면 2로 끝난다', () => {
  const quiet = check('high')
  assert.equal(quiet.status, 0, quiet.stdout + quiet.stderr)
  assert.deepEqual(quiet.findings.notRead, [])
  const unread = check('high', { env: QUIET.unread })
  assert.equal(unread.status, 3)
  assert.match(unread.stdout, /통과로 보지 않음 \(종료 코드 3\)/)
  // 여러 계정 가운데 하나만 못 읽어도 통과가 아니다
  assert.equal(check('high', { profiles: 'acme-quiet,acme-shared', env: { DEMO_EXPIRED: 'acme-shared' } }).status, 3)
  assert.equal(check('high', { env: QUIET.high }).status, 2)
  // 위험도 있고 못 읽은 것도 있으면 찾은 위험이 먼저다
  assert.equal(check('high', { env: { ...QUIET.high, ...QUIET.unread } }).status, 2)
})
test('적은 위험도보다 낮은 것만 있으면 통과다', () => {
  const only = (failOn) => check(failOn, { env: QUIET.medium }).status
  assert.deepEqual([only('high'), only('medium'), only('low')], [0, 2, 2])
})
test('--fail-on을 주지 않으면 위험이 있어도 전처럼 0으로 끝난다', () => {
  assert.equal(check('', { env: QUIET.high }).status, 0)
})
test('점검을 돌리지 못하거나 값이 잘못되면 1로 끝난다', () => {
  assert.equal(check('high', { env: { DEMO_EXPIRED: 'acme-quiet' } }).status, 1)
  for (const wrong of ['', 'critical', 'new', 'new-', 'HIGH']) assert.equal(start(['--fail-on', wrong]).status, 1, wrong)
  assert.match(start(['--fail-on', 'critical']).stderr, /값이 잘못된 옵션: --fail-on critical/)
})
test('new-high는 지난 점검에 없던 것만 본다', () => {
  const out = temp()
  assert.equal(check('new-high', { out }).status, 0)
  assert.equal(check('new-high', { out, env: QUIET.high }).status, 2)
  const same = check('new-high', { out, env: QUIET.high })
  assert.equal(same.status, 0, same.stdout)
  // 지난번에 없던 계정의 위험도 새 위험이다
  assert.equal(check('new-high', { out, env: QUIET.high, profiles: 'acme-quiet,acme-lab' }).status, 2)
  // 비교할 것이 없으면 통과시키지 않는다
  const first = check('new-high', { env: QUIET.high })
  assert.equal(first.status, 2)
  assert.match(first.stdout, /모두 새 위험으로 봄/)
})
test('지난번에도 있었지만 더 위험해진 것은 새 위험이다', () => {
  const out = temp(), first = check('', { out, env: QUIET.high })
  const before = { ...first.findings, findings: first.findings.findings.map((f) => ({ ...f, severity: 'medium' })) }
  writeFileSync(join(first.dir, 'findings.json'), JSON.stringify(before))
  const second = check('new-high', { out, env: QUIET.high })
  assert.deepEqual([second.status, second.findings.changes.added], [2, []])
})
test('지난번에는 조직 정책이 막아 나오지 않은 위험도 새 위험이다', () => {
  const out = temp(), args = ['--profiles', 'acme-team', '--regions', 'ap-northeast-2', '--out', out, '--lang', 'ko']
  start([...args, '--org-profile', 'acme-manager'], fakeAws())
  const shown = new Set(JSON.parse(readFileSync(join(out, readdirSync(out)[0], 'findings.json'))).findings.map((f) => f.id))
  const second = check('new-high', { out, profiles: 'acme-team' })
  assert.ok(second.findings.findings.some((f) => f.severity === 'high' && !shown.has(f.id)))
  assert.equal(second.status, 2)
  // 이 계정은 못 읽은 것이 있어 0이 아니라 3이다
  assert.equal(check('new-high', { out, profiles: 'acme-team' }).status, 3)
})
test('요약에 쓰는 이름과 오류에서 계정 번호, 키 ID, 마크다운을 가린다', () => {
  const arn = 'arn:aws:iam::111122223333:role/@octocat_AKIAIOSFODNN7EXAMPLE'
  const text = summaryOf({
    findings: [{ id: 'a', rule: 'r', severity: 'high', principal: arn }], blocked: [], rules: { r: { title: { ko: '제목' } } }, organization: { accounts: {} }, generatedAt: '2027-01-01T00:00:00Z',
    accounts: [{ id: '111122223333' }], notRead: [{ account: '111122223333', what: { ko: '무엇' }, reason: 'on resource: arn:aws:iam::11112222333' }, { account: '`x`', what: 'y', reason: 'key ASIAIOSF' }],
  }, 'ko')
  assert.doesNotMatch(text, /\d{5}|AKIA|ASIA/)
  assert.match(text, /- 높음: `@octocat_…` \(`…3333`\), 제목/)
  assert.match(text, /- `…3333` `무엇: on resource: arn:aws:iam::…`\n- ` x ` `y: key …`/)
})
test('summary.md에는 짧은 요약만 있고 계정 번호와 키 ID가 없다', () => {
  const out = temp()
  check('', { out, profiles: 'acme-prod,acme-shared', env: { DEMO_STEP: '1' } })
  const { summary, findings } = check('', { out, profiles: 'acme-prod,acme-shared', env: { DEMO_DENY: 'cloudtrail' } })
  assert.match(summary, /## 신규 \(6\)[^#]*`partner-support` \(`acme-prod …3333`\)/)
  assert.match(summary, /## 해소 \(2\)[^#]*temp-debug/)
  assert.match(summary, /## 조회 실패 \(\d+\)[^#]*AssumeRole/)
  assert.equal(summary.split('## 가장 급한 것')[1].match(/^- /gm).length, 5)
  assert.ok(findings.findings.length > 5)
  assert.doesNotMatch(summary, /\d{12}|DEMOACCESSKEY|arn:aws/)
  assert.match(check('', { lang: 'en' }).summary, /^# IAM check summary[\s\S]*## Most urgent \(0\)\n\nNone/)
})
