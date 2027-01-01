// 무작위 정책을 만들어, 정책 문장을 하나씩 직접 평가한 답과 permissions()의 답을 비교한다. 정책의 모든 조합을 예로 적을 수 없어서 둔다.
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { permissions } from '../permissions.mjs'

const POLICIES = Number(process.env.POLICIES ?? 500)
const list = (v) => (v == null ? [] : Array.isArray(v) ? v : [v])
// 늘 같은 정책이 나오게 씨앗을 고정한다
let state = Number(process.env.SEED ?? 1)
const random = (n) => { state = (state * 1103515245 + 12345) & 0x7fffffff; return (state >> 8) % n }
const pick = (from) => from[random(from.length)]
const some = (from) => Array.from({ length: 1 + random(2) }, () => pick(from))

const ID = '111122223333', PASS = 'iam:PassRole'
const role = (name) => `arn:aws:iam::${ID}:role/${name}`
const TARGETS = ['ab', 'ac', 'xb', 'abb', 'zz'].map(role)
// 대상을 정하지 않은 답을 확인할 때 보는 이름들
const LETTERS = ['a', 'b', 'z'], ANYONE = [1, 2, 3].reduce((all) => [...all, ...all.flatMap((x) => LETTERS.map((l) => x + l))], LETTERS).map(role)
const PATTERNS = ['*', ...['*', 'a*', '*b', 'ab', 'a?', 'ab*'].map(role), 'arn:aws:iam::*:role/a*']
const SERVICES = ['ec2', 'lambda', 'ecs-tasks'].map((s) => `${s}.amazonaws.com`)
const CONTEXTS = SERVICES.flatMap((s) => ['true', 'false', undefined].flatMap((mfa) => ['us-east-1', 'us-west-2', 'eu-west-1'].map((region) =>
  ({ 'iam:PassedToService': s, 'aws:MultiFactorAuthPresent': mfa, 'aws:RequestedRegion': region }))))
const OPERATORS = ['StringEquals', 'StringLike', 'StringNotEquals', 'StringNotLike']
const makeCondition = () => Object.fromEntries(Array.from({ length: random(3) }, () => pick([
  () => [pick(OPERATORS), { 'iam:PassedToService': some([...SERVICES, 'ec2*', '*.amazonaws.com', 'l*']) }],
  () => [pick(['Bool', 'BoolIfExists']), { 'aws:MultiFactorAuthPresent': pick(['true', 'false']) }],
  () => [pick(OPERATORS), { 'aws:RequestedRegion': pick(['us-*', 'us-east-1', 'eu-west-1']) }],
])()))
const makeStatement = (Effect) => ({ Effect, Action: PASS, [random(5) ? 'Resource' : 'NotResource']: some(PATTERNS), Condition: makeCondition() })
const makeMany = (Effect, n) => Array.from({ length: n }, () => makeStatement(Effect))

const made = new Map()
const toRegExp = (pattern) => new RegExp(`^${pattern.replace(/[.+^${}()|[\]\\]/g, '\\$&').replaceAll('*', '.*').replaceAll('?', '.')}$`)
const glob = (pattern, text) => (made.get(pattern) ?? made.set(pattern, toRegExp(pattern)).get(pattern)).test(text)
const isMet = (condition, context) => Object.entries(condition).every(([op, keys]) => Object.entries(keys).every(([key, want]) => {
  const value = context[key], isNot = op.includes('Not')
  if (value === undefined) return isNot || op.endsWith('IfExists')
  return list(want).some((w) => op.includes('Like') ? glob(w, value) : w === value) !== isNot
}))
const isAllowed = (statements, target, context) => {
  const hits = statements.filter((s) => (s.Resource ? s.Resource.some((r) => glob(r, target)) : !s.NotResource.some((r) => glob(r, target))) && isMet(s.Condition, context))
  return hits.length > 0 && hits.every((s) => s.Effect === 'Allow')
}

/** iam-lens가 저장된 정책을 읽는 자리에 무작위 정책을 준다 */
function clientOf(identity, boundary) {
  const RUN = { Effect: 'Allow', Action: ['ec2:RunInstances', 'lambda:CreateFunction', 'lambda:InvokeFunction', 'ecs:RegisterTaskDefinition', 'ecs:RunTask'], Resource: '*' }
  const policy = (statements) => ({ name: 'random', policy: { Version: '2012-10-17', Statement: [...statements, RUN] } })
  const answers = { getManagedPoliciesForRole: [], getInlinePoliciesForRole: [policy(identity)], getPermissionsBoundaryForRole: boundary && policy(boundary),
    getScpHierarchyForAccount: [], getRcpHierarchyForAccount: [], allAccounts: [ID], listResources: [] }
  return new Proxy({}, { get: (_, name) => name === 'then' ? undefined : async () => answers[name] })
}

test('무작위 정책에서 되는 권한을 안 된다고 하거나, 조건부인 것을 조건 없이 된다고 하지 않는다', async () => {
  for (let n = 0; n < POLICIES; n++) {
    const identity = [...makeMany('Allow', 1 + random(2)), ...makeMany('Deny', random(3))]
    const boundary = random(2) ? [...makeMany('Allow', 1 + random(2)), ...makeMany('Deny', random(2))] : undefined
    const p = await permissions(clientOf(identity, boundary), role('me'))
    const truthOf = (arn, c) => isAllowed(identity, arn, c) && (!boundary || isAllowed(boundary, arn, c))
    const can = p.anywhere.has(PASS) || p.partly.get(PASS) === false ? 'yes' : p.maybe.has(PASS) || p.partly.has(PASS) ? 'cond' : 'no'
    const about = JSON.stringify({ identity, boundary })
    if (can === 'no') assert.ok(!ANYONE.some((arn) => CONTEXTS.some((c) => truthOf(arn, c))), `되는 대상이 있는데 없다고 함: ${about}`)
    if (can === 'yes') assert.ok(ANYONE.some((arn) => CONTEXTS.every((c) => truthOf(arn, c))), `조건 없이 되는 대상이 없는데 있다고 함: ${about}`)
    for (const arn of TARGETS) {
      const truth = CONTEXTS.map((c) => ({ service: c['iam:PassedToService'], isAllowed: truthOf(arn, c) }))
      const check = (answer, isSure, of, what) => {
        const message = `${what} ${arn} ${about}`
        if (!answer) assert.ok(!of.some((t) => t.isAllowed), `되는데 안 된다고 함: ${message}`)
        if (isSure) assert.ok(of.every((t) => t.isAllowed), `조건부인데 늘 된다고 함: ${message}`)
      }
      const conditions = p.allows(PASS, arn)
      check(conditions, conditions?.includes(undefined), truth, PASS)
      const passes = p.passTo({ arn, trusts: SERVICES.map((who) => ({ kind: 'Service', who })) })
      for (const service of SERVICES) {
        const found = passes.find((x) => x.service === service)
        check(found, found && !found.conditional, truth.filter((t) => t.service === service), service)
      }
    }
  }
})
