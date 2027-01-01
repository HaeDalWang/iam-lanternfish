import assert from 'node:assert/strict'
import { existsSync, mkdtempSync, readFileSync, readdirSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { basename, join } from 'node:path'
import { test } from 'node:test'
import { fakeAws, run, start } from '../demo/run.mjs'

const out = () => ['--out', mkdtempSync(join(tmpdir(), 'iam-lanternfish-test-'))]
/** 오류 스택이 아니라 한 줄로 알려야 한다 */
const oneLine = (r) => { assert.equal(r.status, 1); assert.equal(r.stderr.trim().split('\n').length, 1, r.stderr); return r.stderr }

test('--help는 쓰는 법을 보여 주고 끝난다', () => {
  for (const flag of ['--help', '-h']) {
    const r = start([flag])
    assert.equal(r.status, 0)
    for (const option of ['--profiles', '--regions', '--out']) assert.ok(r.stdout.includes(option), option)
  }
})

test('모르는 옵션과 빈 값은 한 줄로 알린다', () => {
  assert.match(oneLine(start(['--profile', 'acme-prod'])), /모르는 옵션: --profile /)
  assert.match(oneLine(start(['acme-prod'])), /옵션 이름 없이 적은 값: acme-prod /)
  assert.match(oneLine(start(['--out'])), /값이 잘못된 옵션: --out /)
  assert.match(oneLine(start(['--profiles', ' , '])), /하나 이상/)
})

test('AWS CLI가 없으면 설치 안내를 보여 준다', () => {
  const env = fakeAws()
  for (const k of Object.keys(env)) if (k.toUpperCase() === 'PATH') env[k] = ''
  assert.match(oneLine(start(['--profiles', 'a,b', ...out()], env)), /AWS CLI를 찾지 못함.*https:\/\/docs\.aws\.amazon\.com/)
})

test('로그인이 만료되면 다시 로그인하는 명령을 보여 준다', () => {
  assert.match(oneLine(start(['--profiles', 'acme-prod', ...out()], fakeAws({ DEMO_EXPIRED: 'acme-prod' }))), /aws sso login --profile acme-prod$/m)
  assert.match(oneLine(start(['--profiles', 'acme-prod', ...out()], fakeAws({ DEMO_EXPIRED_KEY: 'acme-prod' }))), /임시 자격 증명이 만료됨/)
})

test('--lang en은 터미널 문구를 영어로 바꾸고, 없는 언어는 알린다', () => {
  assert.match(start(['--help', '--lang', 'en']).stdout, /^Usage: iam-lanternfish/)
  assert.match(start(['--lang', 'ko', '--lang=en', '--help']).stdout, /^Usage/)
  assert.match(oneLine(start(['--lang', 'en', '--nope'])), /^Unknown option: --nope /)
  assert.match(oneLine(start(['--lang', 'fr'])), /값이 잘못된 옵션: --lang fr/)
})

test('--lang을 주지 않으면 컴퓨터의 언어를 따르고, 한국어가 아니면 영어다', () => {
  const help = (LC_ALL, LANG = '') => start(['--help'], { ...fakeAws(), LC_ALL, LC_MESSAGES: '', LANG }).stdout
  for (const korean of ['ko_KR.UTF-8', 'ko']) assert.match(help(korean), /^사용법/, korean)
  for (const other of ['en_US.UTF-8', 'ja_JP.UTF-8', 'C', 'kok_IN']) assert.match(help(other), /^Usage/, other)
  assert.match(help('', 'ko_KR.UTF-8'), /^사용법/)
  assert.match(help('en_US.UTF-8', 'ko_KR.UTF-8'), /^Usage/)
})

test('--demo는 AWS CLI 없이 예시 화면을 만들고, 실제 점검이 쓰는 캐시를 건드리지 않는다', () => {
  const home = mkdtempSync(join(tmpdir(), 'iam-lanternfish-test-')), env = { ...fakeAws(), XDG_CACHE_HOME: join(home, 'cache') }
  for (const k of Object.keys(env)) if (k.toUpperCase() === 'PATH') env[k] = ''
  const r = start(['--demo', '--out', join(home, 'out')], env)
  assert.equal(r.status, 0, r.stderr)
  const dir = join(home, 'out', readdirSync(join(home, 'out'))[0])
  const { accounts, findings, organization } = JSON.parse(readFileSync(join(dir, 'findings.json')))
  assert.deepEqual(accounts.map((a) => a.alias).sort(), ['acme-prod', 'acme-shared'])
  assert.ok(findings.length > 0 && Object.values(organization.accounts).every((s) => s === 'applied'))
  assert.ok(!existsSync(join(home, 'cache')))
  // 같은 폴더를 써도 예시 화면과 실제 점검을 서로 비교하지 않는다
  const real = run(join(home, 'out'))
  assert.equal(real.changes, undefined)
  start(['--demo', '--out', join(home, 'out')], env)
  assert.equal(run(join(home, 'out')).changes.since, basename(real.dir))
  // 마지막 줄은 그대로 붙여 넣으면 결과가 열리는 명령이다
  assert.match(r.stdout.trim().split('\n').at(-1), /^열기: (open|xdg-open|explorer) ".*map\.html"$/)
})

test('프로필과 리전 목록의 공백은 지운다', () => {
  const r = start(['--profiles', ' acme-prod, acme-shared ', '--regions', 'ap-northeast-2, us-east-1', ...out()])
  assert.equal(r.status, 0, r.stderr)
  assert.match(r.stdout, /^계정 2 /)
})
