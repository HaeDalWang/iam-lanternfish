// 사용자·Role 하나가 무엇을 할 수 있는지 계산한다. iam-lens의 결과를 "어떤 작업을 어디에, 어떤 조건으로"로 정리한다.
import { iamActionDetails, iamActionsForService, iamResourceTypeDetails, iamServiceKeys } from '@actsecurity/iam-data'
import { Permission, principalCan } from '@actsecurity/iam-lens'
import { PASSED_AS, REUSES, RUNS, trustsService } from './routes.mjs'

export const list = (v) => (v == null ? [] : Array.isArray(v) ? v : [v])
/** 빈 Condition({} 또는 {"StringEquals": {}})은 조건이 없는 것과 같다 */
export const conditionOf = (st) => Object.values(st.Condition ?? {}).some((keys) => Object.keys(keys).length) ? st.Condition : undefined

/** 순서와 대소문자가 달라도 같은 조건이면 같은 글자가 된다 */
const conditionKey = (conditions) => JSON.stringify(Object.entries(conditionOf({ Condition: conditions }) ?? {}).map(([op, keys]) =>
  [op.toLowerCase(), Object.entries(keys).map(([k, v]) => [k.toLowerCase(), [...list(v)].sort()]).sort()]).sort())
// iam-lens(0.1.214)는 같은 작업의 문장 둘을 합칠 때 대상과 조건 값을 따로 합쳐서, 어느 대상에 어느 조건이 붙었는지 잃는다.
// NotResource로 적은 문장과 합칠 때는 하나를 빠뜨리기도 한다. 합쳐도 뜻이 그대로인 것만 합치고 나머지는 따로 둔다.
// 허용, Deny, 권한 경계를 모두 이 함수로 모으므로 여기 한 곳만 바꾼다. iam-lens를 올릴 때 test/pairs.test.mjs로 아직 필요한지 확인한다.
const union = Permission.prototype.union
Permission.prototype.union = function (other) {
  const [mine, theirs] = [this, other].map((p) => conditionKey(p.conditions))
  const isSame = this.resource && other.resource && (mine === theirs || mine === '[]' || theirs === '[]')
  return isSame ? union.call(this, other) : [this, other]
}

/** 와일드카드가 든 두 문자열이 같은 문자열을 가리킬 수 있는가 */
export function overlap(a, b) {
  let row = new Set([0])
  const close = (s, i) => { for (const j of s) if (b[j] === '*') s.add(j + 1); return i }
  close(row)
  for (const c of a) {
    const next = new Set()
    if (c === '*') for (let j = Math.min(...row); j <= b.length; j++) next.add(j)
    else for (const j of row) {
      if (b[j] === '*') next.add(j)
      if (j < b.length && (b[j] === c || b[j] === '?' || c === '?')) next.add(j + 1)
    }
    close(next)
    if (!next.size) return false
    row = next
  }
  return row.has(b.length)
}
const memo = new Map()
const cached = (key, make) => memo.get(key) ?? memo.set(key, make()).get(key)
export const details = (action) => cached(action, async () => {
  const [s, n] = action.split(':')
  const d = await iamActionDetails(s, n).catch(() => null)
  if (!d) return null
  const templates = await Promise.all(d.resourceTypes.map(async (t) => (await iamResourceTypeDetails(s, t.name).catch(() => null))?.arn ?? '*'))
  return { level: d.accessLevel, templates, arns: templates.map((t) => t.replace(/\$\{[^}]*\}/g, '*')) }
})
/** ARN을 콜론 6칸으로 나눈다. 와일드카드는 칸을 넘지 않고, 모자란 칸은 AWS가 *로 채운다. */
export const fields = (arn) => {
  const f = arn === '*' ? [] : arn.split(':')
  return [0, 1, 2, 3, 4, 5].map((i) => i === 5 && f.length > 5 ? f.slice(5).join(':') : f[i] ?? '*')
}
const arnOverlap = (a, b) => { const y = fields(b); return fields(a).every((x, i) => overlap(x, y[i])) }
/** 정책에 적혀 있어도 그 작업이 쓸 수 없는 리소스면 권한이 아니다 */
const usable = (d, r) => /^\*+$/.test(r) || !d || d.arns.some((a) => arnOverlap(r, a))
// 어떤 정책에도 적혀 있지 않을 이름. 이 이름까지 허용하면 그 종류를 전부 허용한 것이다.
export const ANY_NAME = '\u0001'.repeat(64)
/** 와일드카드가 가리키는 이름 가운데 정책에 따로 적히지 않은 하나 */
export const someName = (pattern) => pattern.replaceAll('*', ANY_NAME).replaceAll('?', ANY_NAME[0])
/**
 * pattern이 그 계정에 있는 이 종류의 리소스를 전부 가리키는가.
 * 리전 하나의 전부도 전부로 본다. 제외 목록과 Deny를 볼 때(strict)는 모든 리전이어야 한다.
 */
export function coversAll(pattern, template, principal, strict) {
  if (/^\*+$/.test(pattern)) return true
  if (template === '*') return false
  // 로그 그룹 ARN은 끝에 :*를 붙여 적는 것이 보통이다
  if (!template.includes(':log-stream:')) pattern = pattern.replace(/(:log-group:[^:]+):\*$/, '$1')
  const [, partition, , , account] = principal.split(':')
  const known = { Partition: partition, Account: account, ...(!strict && { Region: fields(pattern)[3].replaceAll('*', ANY_NAME) }) }
  return arnOverlap(pattern, template.replace(/\$\{([^}]*)\}/g, (_, k) => known[k] ?? ANY_NAME))
}
const allActions = new Map()
for (const s of await iamServiceKeys()) for (const n of await iamActionsForService(s)) {
  const key = `${s}|${(await details(`${s}:${n}`))?.level}`
  allActions.set(key, (allActions.get(key) ?? 0) + 1)
}
const total = [...allActions.values()].reduce((a, b) => a + b)

// 대상 제한이 없으면 관리자가 될 수 있는 IAM 작업. pathfinding.cloud의 IAM 경로와 비교해 채웠다.
export const ESCALATE = ['iam:AttachRolePolicy', 'iam:AttachUserPolicy', 'iam:AttachGroupPolicy', 'iam:PutRolePolicy', 'iam:PutUserPolicy', 'iam:PutGroupPolicy',
  'iam:CreatePolicyVersion', 'iam:SetDefaultPolicyVersion', 'iam:UpdateAssumeRolePolicy', 'iam:AddUserToGroup',
  'iam:CreateAccessKey', 'iam:CreateLoginProfile', 'iam:UpdateLoginProfile']
/** iam:PassedToService 조건이 이 서비스를 허용하는가: 'yes' | 'cond'(다른 조건이 더 있음) | null */
function passedTo(condition, service) {
  const names = [service, ...list(PASSED_AS[service])]
  let rest = false
  for (const [op, keys] of Object.entries(condition ?? {})) for (const [key, want] of Object.entries(keys)) {
    if (key.toLowerCase() === 'iam:passedtoservice' && /^(ForAnyValue:)?String(Equals|Like)(IfExists|IgnoreCase)?$/i.test(op)) {
      if (!list(want).some((w) => names.some((n) => overlap(w, n)))) return null
    } else rest = true
  }
  return rest ? 'cond' : 'yes'
}

/** 조건부 Deny나 값을 모르는 정책 변수 때문에 되는지 확신할 수 없는 권한에 붙이는 조건 */
const UNSURE = { Unknown: { 'policy-variable-or-deny': [] } }
export async function permissions(client, arn) {
  const policy = await principalCan(client, { principal: arn })
  const groups = new Map()
  const scoped = new Map() // 작업 → 그 작업이 든 묶음
  const anywhere = new Set() // 대상 제한 없이, 조건도 없이 허용된 작업
  const maybe = new Map() // 대상 제한은 없지만 조건이 붙은 작업 → 조건
  const partly = new Map() // 일부 대상에만 되는 작업 → 조건이 맞을 때만인가
  const denies = list(policy.Statement).filter((s) => s.Effect === 'Deny')
  // 대부분의 Role에는 Deny가 없거나 몇 개뿐이다. 작업마다 모두 훑지 않게 작업별로 모아 둔다.
  const deniesOf = Object.groupBy(denies.flatMap((s) => list(s.Action).map((a) => [a, s])), ([a]) => a)
  const whole = (d, st, strict) => (d?.templates.length ? d.templates : ['*']).filter((t) => st.NotResource
    ? !list(st.NotResource).some((r) => coversAll(r, t, arn, !strict)) : list(st.Resource).some((r) => coversAll(r, t, arn, strict)))
  const name = arn.split('/').at(-1)
  // 값을 모르는 정책 변수는 무엇이든 될 수 있으므로 조건이 붙은 것으로 본다
  const bind = (r) => r.replace(/\$\{aws:username\}/gi, arn.includes(':user/') ? name : '').replace(/\$\{aws:PrincipalAccount\}/gi, arn.split(':')[4])
  for (const st of list(policy.Statement)) {
    if (st.Effect !== 'Allow') continue
    const condition = conditionOf(st)
    const conditional = !!condition
    for (const action of list(st.Action)) {
      const d = await details(action)
      const on = st.NotResource ?? list(st.Resource).filter((r) => usable(d, r))
      const all = whole(d, st)
      if (!list(on).length || (st.NotResource && !all.length)) continue
      const denied = list(deniesOf[action]).filter(([, s]) => !conditionOf(s)).flatMap(([, s]) => whole(d, s, true))
      const open = all.filter((t) => !denied.includes(t))
      // 버킷 쪽 ARN을 모두 막아도 S3 액세스 포인트로는 될 수 있다. 액세스 포인트가 있는지는 읽지 않으므로 조건부로 본다.
      if (open.length && open.every((t) => t.includes(':accesspoint'))) maybe.set(action, condition ?? UNSURE)
      else if (open.length) conditional ? maybe.set(action, condition) : anywhere.add(action)
      // 적힌 대상마다, 그 안의 아무 이름 하나가 Deny에 걸리지 않으면 되는 것이다
      const isDenied = (one) => list(deniesOf[action]).some(([, s]) => !conditionOf(s) && (s.NotResource ? !list(s.NotResource).some((x) => arnOverlap(x, one)) : list(s.Resource).some((x) => arnOverlap(x, one))))
      for (const r of st.NotResource ? [] : on.filter((r) => !/^\*+$/.test(r))) {
        const bound = bind(r)
        if (/\$\{aws:username\}/i.test(r) && !arn.includes(':user/')) continue // Role에는 사용자 이름이 없어 아무 대상과도 맞지 않는다
        if (!isDenied(someName(bound))) partly.set(action, (conditional || bound.includes('${')) && (partly.get(action) ?? true))
      }
      const service = action.split(':')[0]
      const level = d?.level ?? 'Unknown'
      const same = JSON.stringify([service, level, !!st.NotResource, on, condition])
      if (!groups.has(same)) groups.set(same, { service, level, resources: list(on), except: !!st.NotResource, conditional, condition, actions: [] })
      groups.get(same).actions.push(action.split(':')[1])
      scoped.set(action, [...list(scoped.get(action)), groups.get(same)])
    }
  }
  /** 이 대상에 닿는가: true | 'cond'(모르는 변수가 있음) | false */
  const reaches = (r, target) => {
    const bound = bind(r)
    return arnOverlap(bound, target) || (arnOverlap(bound.replace(/\$\{[^}]*\}/g, '*'), target) && 'cond')
  }
  const applies = (resources, except, target) => {
    const hits = resources.map((r) => reaches(r, target))
    const hit = hits.includes(true) ? true : hits.includes('cond') ? 'cond' : false
    return except ? (hit === 'cond' ? 'cond' : !hit) : hit
  }
  const scopes = (action) => list(scoped.get(action))
  /** 이 작업을 (그 대상에) 할 수 있으면 붙은 조건 목록, 없으면 null */
  const allows = (action, target) => {
    const mine = scopes(action)
    if (!target) return mine.length ? mine.map((c) => c.condition) : null
    const hit = mine.map((c) => ({ c, on: applies(c.resources, c.except, target) })).filter((x) => x.on)
    if (!hit.length) return null
    const against = list(deniesOf[action]).map(([, s]) => ({ s, on: applies(list(s.NotResource ?? s.Resource), !!s.NotResource, target) })).filter((x) => x.on)
    if (against.some((x) => x.on === true && !conditionOf(x.s))) return null
    return hit.map(({ c, on }) => c.condition ?? (on === 'cond' || against.length ? UNSURE : undefined))
  }
  /** 대상을 정하지 않고 이 작업이 되는가: true | 'cond' | false. 모든 대상을 막는 Deny는 allows(action)에 나오지 않아 따로 본다. */
  const does = async (action) => {
    const conditions = allows(action)
    const d = await details(action)
    const against = conditions ? list(deniesOf[action]).map(([, s]) => s).filter((s) => whole(d, s, true).length === (d?.templates.length || 1)) : []
    if (!conditions || against.some((s) => !conditionOf(s))) return false
    return against.length || conditions.every(Boolean) ? 'cond' : true
  }
  /** 이 작업들을 다 할 수 있는 묶음만 남긴다. 조건이 붙어야 되는 작업이 하나라도 있으면 조건부다. */
  const doableOf = async (table) => (await Promise.all(table.map(async (row) => ({ ...row, each: await Promise.all(row.needs.map(does)) }))))
    .filter((row) => row.each.every(Boolean)).map(({ each, ...row }) => ({ ...row, conditional: !!row.isUnsure || each.includes('cond') }))
  const runs = await doableOf(RUNS), reuses = await doableOf(REUSES)
  /** 이 Role을 넘겨서 실행할 수 있는 서비스: [{ service, conditional }] */
  const passTo = (role) => {
    const mine = runs.filter((r) => trustsService(role, r.service))
    const conditions = mine.length ? list(allows('iam:PassRole', role.arn)) : []
    return [...new Set(mine.map((r) => r.service))].map((service) => ({ service, how: conditions.map((c) => passedTo(c, service)) }))
      .filter((x) => x.how.some(Boolean))
      .map(({ service, how }) => ({ service, conditional: !how.includes('yes') || mine.every((r) => r.service !== service || r.conditional) }))
  }
  /** 이미 있는 리소스가 이 Role을 쓰고 있으면 얻을 수 있는 길: { service, action } | undefined */
  const reuse = (role) => reuses.filter((r) => trustsService(role, r.service)).map((r) => ({ service: r.service, action: r.needs.at(-1) }))[0]
  const can = [...groups.values()].map(({ condition, ...c }) => ({ ...c }))
  for (const c of can) if (c.actions.length === allActions.get(`${c.service}|${c.level}`)) c.actions = ['*']
  const broad = anywhere.size > total * 0.9
  const admin = broad && anywhere.has('iam:AttachRolePolicy')
  // 조건이 맞을 때만 관리자이거나, 조건이 맞을 때만 IAM을 마음대로 바꿀 수 있다
  const some = new Set([...anywhere, ...maybe.keys()])
  const only = ESCALATE.filter((a) => !anywhere.has(a) && maybe.has(a))
  const ifCondition = !admin && ((some.size > total * 0.9 && some.has('iam:AttachRolePolicy')) || only.length)
    ? [...new Set((only.length ? only : [...maybe.keys()]).flatMap((a) => Object.values(maybe.get(a)).flatMap(Object.keys)))] : null
  return { can, passTo, reuse, allows, scopes, anywhere, maybe, partly, broad, admin, ifCondition, denies }
}
