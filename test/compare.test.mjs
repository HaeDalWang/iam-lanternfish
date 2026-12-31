import assert from 'node:assert/strict'
import { mkdtempSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { before, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { accounts } from '../demo/acme.mjs'
import { fakeAws, run, start } from '../demo/run.mjs'

const tool = fileURLToPath(new URL('../tools/compare.mjs', import.meta.url))
const out = mkdtempSync(join(tmpdir(), 'iam-lanternfish-test-'))
const compare = (env = {}, ...args) => {
  const r = start(['--profile', 'acme-lab', '--out', out, '--cases', '30', ...args], fakeAws(env), tool)
  return { ...r, result: r.stdout && JSON.parse(r.stdout) }
}
let allowed // 시뮬레이터가 뭐든 허용이라고 할 때
before(() => { run(out, {}, 'acme-lab'); allowed = compare({ DEMO_SIMULATOR: 'allowed' }) })

test('시뮬레이터와 답이 같으면 다른 것이 0건이다', () => {
  const { status, result } = compare({}, '--cases', '150')
  assert.equal(status, 0)
  assert.ok(result.compared > 100, result.compared)
  assert.deepEqual([result.same, result.saidNoButAllowed, result.saidYesButDenied, result.differences], [result.compared, 0, 0, []])
  assert.equal(result.compared + Object.values(result.notCompared).reduce((a, b) => a + b, 0), result.cases)
})

test('못 한다고 했는데 되는 것과 된다고 했는데 안 되는 것을 따로 센다', () => {
  assert.ok(allowed.result.saidNoButAllowed > 0)
  assert.equal(allowed.result.saidYesButDenied, 0)
  const denied = compare({ DEMO_SIMULATOR: 'implicitDeny' }).result
  assert.ok(denied.saidYesButDenied > 0)
  assert.equal(denied.saidNoButAllowed, 0)
})

test('결과에 계정 번호와 이름이 남지 않는다', () => {
  assert.match(allowed.result.differences[0].principal, /^arn:aws:iam::\*{12}:(user|role)\/#\d+$/)
  const { id, iam } = accounts()['acme-lab']
  // 작업 이름과 리소스 종류는 AWS가 공개한 이름이라 찍어도 된다. app-integrations, app-instance/ 같은 것이 아래 이름과 겹치지 않게 뺀다.
  const printed = allowed.stdout.replace(/"(action|resourceType)": "[^"]*"/g, '')
  for (const secret of [id, ...iam.RoleDetailList.map((r) => `/${r.RoleName}`), ...iam.UserDetailList.map((u) => `/${u.UserName}`), 'app-', 'team-policy']) assert.ok(!printed.includes(secret), secret)
})

test('같은 --seed는 같은 것을 비교한다', () => {
  assert.deepEqual(compare({ DEMO_SIMULATOR: 'allowed' }).result, allowed.result)
  assert.notDeepEqual(compare({ DEMO_SIMULATOR: 'allowed' }, '--seed', '2').result.differences, allowed.result.differences)
})

test('비교하지 못한 것은 같다고 세지 않고 이유별로 센다', () => {
  for (const [env, reason] of [[{ DEMO_SIMULATOR: 'scp' }, 'blockedByScp'], [{ DEMO_DENY: 'simulate-principal-policy' }, 'AccessDeniedException']]) {
    const { status, result } = compare(env)
    assert.equal(status, 1)
    assert.equal(result.compared, 0)
    assert.ok(result.notCompared[reason] > 0, reason)
  }
})

test('이 계정의 결과가 없으면 먼저 점검하라고 알린다', () => {
  const { status, stderr } = start(['--profile', 'acme-prod', '--out', out], fakeAws(), tool)
  assert.equal(status, 1)
  assert.match(stderr, /Run iam-lanternfish with the same profile first/)
})

test('저장된 데이터가 없거나 깨졌으면 비교하지 않고, 오류에 이름을 남기지 않는다', () => {
  const broken = mkdtempSync(join(tmpdir(), 'iam-lanternfish-test-'))
  const { dir } = run(broken, {}, 'acme-lab')
  const again = () => start(['--profile', 'acme-lab', '--out', broken, '--cases', '20'], fakeAws(), tool)
  const role = join(dir, 'iam-data', 'aws', 'aws', 'accounts', '222233334444', 'iam', 'role')
  for (const name of readdirSync(role)) writeFileSync(join(role, name, 'metadata.json'), '{"arn": "arn:aws:iam::222233334444:role/x"')
  const damaged = again()
  assert.deepEqual([damaged.status, damaged.stdout], [1, ''])
  assert.match(damaged.stderr, /^Could not read the saved result \(\w+\)/)
  assert.ok(!damaged.stderr.includes('222233334444'))
  rmSync(join(dir, 'iam-data'), { recursive: true })
  const missing = again()
  assert.deepEqual([missing.status, missing.stdout], [1, ''])
  assert.match(missing.stderr, /incomplete/)
})
