// 무엇부터 고칠까: 한 곳을 고치면 관리자까지 가는 경로가 몇 개 끊기는지
import assert from 'node:assert/strict'
import { mkdtempSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { run } from '../demo/run.mjs'
import { findFixes } from '../fixes.mjs'

const assume = (from, to) => ({ how: 'assume', from, to }), pass = (from, to) => ({ how: 'pass', from, to, service: 'lambda.amazonaws.com' })
const find = (hops, { edits = [], weak = [], strong = ['admin', ...weak], entrances = [], names = [] } = {}) =>
  findFixes({ principals: [...new Set([...names, ...hops.flatMap((h) => [h.from, h.to])])].map((arn) => ({ arn })), hops, edits, strong: new Set(strong), weak: new Map(weak.map((x) => [x, ['iam:CreateRole']])), sure: new Set(), entrances })
const short = (found) => found.fixes.map((f) => `${f.kind} ${f.principal} ${f.cuts}/${f.paths}`)

test('하나를 고치면 여러 경로가 끊기는 곳이 먼저 나온다', () => {
  // a, b, c → gate → admin
  const found = find([assume('a', 'gate'), assume('b', 'gate'), assume('c', 'gate'), pass('gate', 'admin')])
  assert.equal(found.paths, 4)
  assert.deepEqual(short(found), ['permission gate 4/4'])
  assert.deepEqual(found.fixes[0].actions, ['iam:PassRole'])
})
test('돌아가는 길이 있으면 끊긴 것으로 세지 않는다', () => {
  // a는 gate를 막아도 side로 간다
  const found = find([assume('a', 'gate'), assume('b', 'gate'), pass('gate', 'admin'), assume('a', 'side'), pass('side', 'admin')])
  const [first] = found.fixes
  assert.deepEqual([first.principal, first.cuts, first.paths], ['gate', 2, 4]) // gate와 b. a는 남는다
  // 두 곳을 다 막아야 a가 끊긴다
  assert.deepEqual(found.fixes[1].cuts, 2)
  assert.deepEqual(short(find([assume('a', 'x'), assume('a', 'y')], { strong: ['x', 'y'] })), ['permission a 1/1'])
})
test('정책을 바꿔 주는 관계도 경로로 세고, 경로가 없으면 고칠 곳도 없다', () => {
  // a는 b로 넘어간 뒤 b의 권한으로 자기 정책을 바꾼다
  const found = find([assume('a', 'b')], { strong: [], edits: [{ from: 'b', to: 'a', action: 'iam:PutRolePolicy' }] })
  assert.deepEqual(short(found), ['trust b 1/1'])
  assert.deepEqual(find([pass('a', 'b')]), { paths: 0, outside: 0, fixes: [], stuck: undefined })
})
test('신뢰 정책에 직접 적힌 주체는 권한을 줄여도 넘어가므로, 신뢰 정책만 고칠 곳으로 낸다', () => {
  const direct = (from, to) => ({ ...assume(from, to), direct: true })
  assert.deepEqual(short(find([direct('a', 'admin')])), ['trust admin 1/1'])
  // 두 Role이 각각 직접 적어 두었으면 한 곳만 고쳐서는 끊기지 않는다
  const stuck = find([direct('a', 'x'), direct('a', 'y')], { strong: ['x', 'y'] })
  assert.deepEqual([stuck.fixes, stuck.stuck], [[], 1])
})
test('끝이 관리자가 아니라 IAM을 바꿀 수 있는 주체면 그 권한을 줄이는 것도 고칠 곳이다', () => {
  const hops = [pass('a', 'maker'), pass('b', 'maker')]
  const found = find(hops, { weak: ['maker'] })
  assert.deepEqual([short(found), found.fixes[0].actions], [['permission maker 2/2'], ['iam:CreateRole']])
  assert.deepEqual(short(find(hops, { strong: ['maker'] }))[0], 'permission b 1/2')
})
test('두 Role을 함께 거쳐야 하는 길에도 줄일 권한이 적힌다', () => {
  const found = find([pass('z', 'b'), pass('z', 'c')], { strong: [], edits: [{ from: 'b', to: 'c', action: 'iam:PutRolePolicy' }] })
  assert.ok(found.fixes.every((f) => f.kind === 'trust' || f.actions.length))
})
test('외부에서 조건 없이 시작하는 경로를 끊는 곳이 더 적게 끊어도 먼저다', () => {
  const found = find([assume('a', 'gate'), assume('b', 'gate'), pass('gate', 'admin')], { entrances: ['open'], strong: ['admin', 'open'], names: ['open'] })
  assert.deepEqual([found.paths, found.outside], [4, 1])
  assert.deepEqual(short(found), ['trust open 1/4', 'permission gate 3/3'])
  assert.equal(found.fixes[0].cutsOutside, 1)
})
test('무작위 연결에서 첫 번째 고칠 곳이 정말로 가장 많이 끊는다', () => {
  let seed = 7
  const random = (n) => (seed = (seed * 48271) % 2147483647) % n
  for (let round = 0; round < 300; round++) {
    const names = Array.from({ length: 7 }, (_, i) => `n${i}`), pick = () => names[random(7)]
    const hops = Array.from({ length: 9 }, () => ({ ...(random(2) ? assume : pass)(pick(), pick()), direct: false })).map((h) => ({ ...h, direct: h.how === 'assume' && random(3) === 0 })).filter((h) => h.from !== h.to)
    const edits = Array.from({ length: random(3) }, () => ({ from: pick(), to: pick(), action: 'iam:PutRolePolicy' })), strong = new Set(['n0', 'n1']), weak = new Map([['n1', ['iam:CreateRole']]])
    // 답을 따로 계산한다: 연결을 실제로 지우고 갈 수 있는지 처음부터 다시 본다
    const isAdmin = (start, left, changes, ends = ['n0', 'n1']) => {
      const seen = new Set([start])
      for (const x of seen) for (const h of left) if (h.from === x) seen.add(h.to)
      return ends.some((x) => seen.has(x)) || changes.some((e) => seen.has(e.from) && seen.has(e.to))
    }
    const starts = names.filter((n) => !strong.has(n) && !edits.some((e) => e.from === n && e.to === n) && isAdmin(n, hops, edits))
    const cutBy = names.flatMap((n) => [
      starts.filter((s) => !isAdmin(s, hops.filter((h) => h.from !== n || h.direct), edits.filter((e) => e.from !== n), n === 'n1' ? ['n0'] : undefined)).length,
      starts.filter((s) => !isAdmin(s, hops.filter((h) => h.how !== 'assume' || h.to !== n), edits)).length,
    ])
    const found = findFixes({ principals: names.map((arn) => ({ arn })), hops, edits, strong, weak, sure: new Set(), entrances: [] })
    assert.equal(found.paths, starts.length)
    assert.equal(found.fixes[0]?.cuts ?? 0, Math.max(...cutBy), JSON.stringify({ hops, edits }))
  }
})
test('실제 도구로 가상 계정을 점검해도 같은 답이 나온다', () => {
  const { fixFirst } = run(mkdtempSync(join(tmpdir(), 'lantern-fix-')))
  assert.deepEqual([fixFirst.paths, fixFirst.outside], [5, 1])
  // 외부 협력사가 들어오는 Role의 권한을 줄이면 그 Role에서 시작하는 경로와 외부에서 시작하는 경로가 같이 끊긴다
  const [first, second] = fixFirst.fixes
  assert.ok(first.principal.endsWith('role/partner-support') && first.cuts === 2 && first.cutsOutside === 1 && first.actions.includes('lambda:UpdateFunctionCode'))
  // cdk-deploy는 PassRole만 막으면 이미 있는 스택을 바꿔서 돌아간다. 그래서 둘 다 적는다.
  assert.ok(second.principal.includes('deploy') && second.cuts === 2)
  assert.deepEqual(second.actions, ['cloudformation:UpdateStack', 'iam:PassRole'])
})
