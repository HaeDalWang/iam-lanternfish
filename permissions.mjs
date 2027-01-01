// 사용자·Role 하나가 무엇을 할 수 있는지 계산한다. iam-lens의 결과를 "어떤 작업을 어디에, 어떤 조건으로"로 정리한다.
import { iamActionDetails, iamActionsForService, iamResourceTypeDetails, iamServiceKeys } from '@actsecurity/iam-data'
import { Permission, principalCan } from '@actsecurity/iam-lens'
import { PASSED_AS, REUSES, RUNS, trustsService } from './routes.mjs'

export const list = (v) => (v == null ? [] : Array.isArray(v) ? v : [v])
/** 빈 Condition({} 또는 {"StringEquals": {}})은 조건이 없는 것과 같다 */
export const conditionOf = (st) => Object.values(st.Condition ?? {}).some((keys) => Object.keys(keys).length) ? st.Condition : undefined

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

// ---------- iam-lens(0.1.214) 고쳐 쓰기 ----------
// iam-lens는 정책 문장을 작업마다 Permission으로 바꿔 합치고(union) 겹치고(intersections) 뺀다(subtract). 조건이 붙거나 대상이 일부만 겹치면
// 되는 권한을 버리거나 안 되는 권한을 남기는 곳이 있어 그 셋을 바꾼다. 조건 값은 계산하지 않고 모두 남겨 두고, 대상이 겹치는지 모르면 조건부로 남긴다.
// iam-lens를 올릴 때는 이 묶음을 빼고 test/pairs.test.mjs를 돌려 아직 필요한지 본다.
/** 조건부 Deny나 값을 모르는 정책 변수 때문에 되는지 확신할 수 없는 권한에 붙이는 조건 */
const PARTLY = 'policy-variable-or-deny'
const UNSURE = { Unknown: { [PARTLY]: [] } }
const isEverything = (r) => /^\*+$/.test(r)
/** 정책 변수는 무엇이든 될 수 있다 */
const withoutVariables = (r) => r.replace(/\$\{[^}]*\}/g, '*')
const meets = (a, b) => a === b || overlap(withoutVariables(a), withoutVariables(b))
/** a가 b를 전부 덮는가. b의 *는 a의 *로만 덮인다. */
const covers = (a, b) => a === b || isEverything(a) || cached(`covers ${a}`, () =>
  new RegExp(`^${a.replace(/[.+^${}()|[\]\\]/g, '\\$&').replaceAll('*', '.*').replaceAll('?', '[^*$]')}$`, 's')).test(b)
const isSameList = (a, b) => a === b || (a?.length === b?.length && !!a?.every((x) => b.includes(x)))
const keyOf = new WeakMap() // 조건 객체 → 아래 글자. Deny가 많으면 같은 조건을 수십만 번 비교한다.
/** 순서와 대소문자가 달라도 같은 조건이면 같은 글자가 된다 */
function conditionKey({ conditions }) {
  if (!conditions) return '[]'
  if (!keyOf.has(conditions)) keyOf.set(conditions, cached(`condition ${JSON.stringify(conditions)}`, () => !conditionOf({ Condition: conditions }) ? '[]'
    : JSON.stringify(Object.entries(conditions).map(([op, keys]) => [op.toLowerCase(), Object.entries(keys).map(([k, v]) => [k.toLowerCase(), [...list(v)].sort()]).sort()]).sort())))
  return keyOf.get(conditions)
}
const change = (p, { resource, notResource, conditions = p.conditions }) => new Permission(p.effect, p.service, p.action, resource, notResource, conditions)
/** 두 조건을 모두 만족해야 하는 조건. 연산자가 같으면 뒤에 &를 붙여 둘 다 남긴다. */
function bothConditions(a, b) {
  const all = { ...a }
  for (const [op, keys] of Object.entries(b ?? {})) {
    let name = op
    while (name in all) name += '&'
    all[name] = keys
  }
  return all
}
/** 대상과 조건 값을 따로 합치면 어느 대상에 어느 조건이 붙었는지 잃는다. 조건이 같을 때만 대상을 합치고 NotResource는 합치지 않는다. */
Permission.prototype.union = function (other) {
  const [mine, theirs] = [this, other].map(conditionKey)
  if (mine === theirs && isSameList(this.resource, other.resource) && isSameList(this.notResource, other.notResource)) return [this]
  if (!this.resource || !other.resource) return [this, other]
  const includes = (a, b) => b.resource.every((r) => a.resource.some((x) => covers(x, r)))
  if ((mine === theirs || mine === '[]') && includes(this, other)) return [this]
  if ((mine === theirs || theirs === '[]') && includes(other, this)) return [other]
  return mine === theirs ? [change(this, { resource: [...new Set([...this.resource, ...other.resource])] })] : [this, other]
}
Permission.prototype.intersections = function (other) {
  const conditions = conditionKey(this) === conditionKey(other) ? this.conditions : bothConditions(this.conditions, other.conditions)
  const make = (resource, notResource, unsure) => change(this, { resource, notResource, conditions: unsure ? { ...conditions, ...UNSURE } : conditions })
  if (this.notResource && other.notResource) return [make(undefined, [...new Set([...this.notResource, ...other.notResource])])]
  const sure = new Set(), unsure = new Set(), found = []
  if (this.resource && other.resource) for (const a of this.resource) for (const b of other.resource) {
    if (covers(b, a)) sure.add(a)
    else if (covers(a, b)) sure.add(b)
    else if (meets(a, b)) unsure.add(a)
  } else {
    const [resource, except] = this.resource ? [this.resource, other.notResource] : [other.resource, this.notResource]
    for (const r of resource) {
      if (except.some((n) => covers(n, r))) continue
      if (!except.some((n) => meets(n, r))) sure.add(r)
      else if (isEverything(r)) found.push(make(undefined, except))
      else unsure.add(r)
    }
  }
  if (sure.size) found.push(make([...sure]))
  if (unsure.size) found.push(make([...unsure], undefined, true))
  return found
}
/** 확실히 막힌 대상만 빼고, 나머지에 닿는 Deny는 문장 그대로 남긴다. 남은 Deny는 permissions()가 대상마다 확인한다. */
Permission.prototype.subtract = function (deny) {
  const isSure = conditionKey(deny) === '[]' || conditionKey(this) === conditionKey(deny)
  // 몇 개만 빼고 다 막는 Deny는 그 몇 개만 허용하는 것과 같다
  if (isSure && deny.notResource) return this.intersections(change(this, { resource: deny.notResource }))
  if (!this.resource) {
    if (isSure && deny.resource?.some(isEverything)) return []
    return deny.resource?.every((d) => this.notResource.some((n) => covers(n, d))) ? [this] : [this, deny]
  }
  const isTouched = (r) => deny.resource ? deny.resource.some((d) => meets(d, r)) : !deny.notResource.some((n) => covers(n, r))
  const left = isSure ? this.resource.filter((r) => !deny.resource.some((d) => covers(d, r))) : this.resource
  if (!left.length) return []
  const allow = left.length === this.resource.length ? this : change(this, { resource: left })
  return left.some(isTouched) ? [allow, deny] : [allow]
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
/** iam:PassedToService 값이 name일 때 이 조건이 맞는가: 'yes' | 'cond'(다른 조건이 더 있음) | null */
function passedAs(condition, name) {
  let rest = false
  for (const [op, keys] of Object.entries(condition ?? {})) for (const [key, want] of Object.entries(keys)) {
    const [, not, how, ignoreCase] = (key.toLowerCase() === 'iam:passedtoservice' && op.match(/^(?:ForAnyValue:)?String(Not)?(Equals|Like)(IgnoreCase)?(?:IfExists)?&*$/i)) || []
    if (!how || list(want).some((w) => w.includes('${'))) { rest = true; continue }
    // StringEquals의 *는 와일드카드가 아니라 글자다
    const fits = (w) => /like/i.test(how) ? overlap(w, name) : ignoreCase ? w.toLowerCase() === name : w === name
    if (list(want).some(fits) === !!not) return null
  }
  return rest ? 'cond' : 'yes'
}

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
  const conditionKeys = new Map() // 조건부 Deny 문장 → 그 문장이 보는 조건 키
  const keysOf = (s) => conditionKeys.get(s) ?? conditionKeys.set(s, Object.assign({}, ...Object.values(s.Condition))).get(s)
  const name = arn.split('/').at(-1)
  // 값을 모르는 정책 변수는 무엇이든 될 수 있으므로 조건이 붙은 것으로 본다
  const bind = (r) => r.replace(/\$\{aws:username\}/gi, arn.includes(':user/') ? name : '').replace(/\$\{aws:PrincipalAccount\}/gi, arn.split(':')[4])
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
  /** 이 대상을 막는 Deny가 있는가: true | 'cond'(조건이 맞을 때만) | false */
  const deniedBy = (statements, target) => {
    const hits = statements.map((s) => ({ s, on: applies(list(s.NotResource ?? s.Resource), !!s.NotResource, target) })).filter((x) => x.on)
    return hits.some((x) => x.on === true && !conditionOf(x.s)) ? true : hits.length > 0 && 'cond'
  }
  /** 이 대상이 가리키는 이름 하나. 계정 번호 자리가 *면 이 계정을 본다. */
  const oneOf = (r) => someName(fields(r).map((f, i) => i === 4 && f === '*' ? arn.split(':')[4] : f).join(':'))
  for (const st of list(policy.Statement)) {
    if (st.Effect !== 'Allow') continue
    const condition = conditionOf(st)
    const conditional = !!condition
    for (const action of list(st.Action)) {
      const d = await details(action)
      const on = st.NotResource ?? list(st.Resource).filter((r) => usable(d, r))
      const all = whole(d, st)
      if (!list(on).length || (st.NotResource && !all.length)) continue
      const against = list(deniesOf[action]).map(([, s]) => s)
      const denied = against.filter((s) => !conditionOf(s)).flatMap((s) => whole(d, s, true))
      const open = all.filter((t) => !denied.includes(t))
      // 남은 종류를 모두 막는 조건부 Deny가 있으면 그 조건에 달렸다
      const held = against.filter(conditionOf).map((s) => ({ s, types: whole(d, s, true) })).filter((h) => h.types.length)
      const isHeld = open.every((t) => t.includes(':accesspoint') || held.some((h) => h.types.includes(t)))
      // 버킷 쪽 ARN을 모두 막아도 S3 액세스 포인트로는 될 수 있다. 액세스 포인트가 있는지는 읽지 않으므로 조건부로 본다.
      if (open.length && open.every((t) => t.includes(':accesspoint'))) maybe.set(action, condition ?? UNSURE)
      else if (open.length && isHeld) maybe.set(action, { ...condition, Deny: Object.assign({}, ...held.map((h) => keysOf(h.s))) })
      else if (open.length) conditional ? maybe.set(action, condition) : anywhere.add(action)
      // 적힌 대상마다, 그 안의 아무 이름 하나가 Deny에 걸리지 않으면 되는 것이다
      for (const r of st.NotResource ? [] : on.filter((r) => !/^\*+$/.test(r))) {
        const bound = bind(r)
        if (/\$\{aws:username\}/i.test(r) && !arn.includes(':user/')) continue // Role에는 사용자 이름이 없어 아무 대상과도 맞지 않는다
        const blocked = deniedBy(against, oneOf(bound))
        if (blocked !== true) partly.set(action, (conditional || bound.includes('${') || blocked === 'cond') && (partly.get(action) ?? true))
      }
      const service = action.split(':')[0]
      const level = d?.level ?? 'Unknown'
      const same = JSON.stringify([service, level, !!st.NotResource, on, condition])
      if (!groups.has(same)) groups.set(same, { service, level, resources: list(on), except: !!st.NotResource, conditional, condition, actions: [] })
      groups.get(same).actions.push(action.split(':')[1])
      scoped.set(action, [...list(scoped.get(action)), groups.get(same)])
    }
  }
  const scopes = (action) => list(scoped.get(action))
  /** 이 대상에 적용되는 허용과 Deny: { allowed: [{ condition, on }], against: [{ condition, on }] }. 조건 없이 막혀 있으면 allowed가 빈다. */
  const ruling = (action, target) => {
    const on = (groups) => groups.map((x) => ({ condition: x.condition, on: applies(x.resources, x.except, target) })).filter((x) => x.on)
    const against = on(list(deniesOf[action]).map(([, s]) => ({ condition: conditionOf(s), resources: list(s.NotResource ?? s.Resource), except: !!s.NotResource })))
    return { allowed: against.some((x) => x.on === true && !x.condition) ? [] : on(scopes(action)), against }
  }
  /** 이 작업을 (그 대상에) 할 수 있으면 붙은 조건 목록, 없으면 null */
  const allows = (action, target) => {
    const mine = scopes(action)
    if (!target) return mine.length ? mine.map((c) => c.condition) : null
    const { allowed, against } = ruling(action, target)
    return allowed.length ? allowed.map(({ condition, on }) => on === 'cond' || against.length ? { ...condition, ...UNSURE } : condition) : null
  }
  /** 대상을 정하지 않고 이 작업이 되는가: true | 'cond' | false */
  const does = (action) => anywhere.has(action) || partly.get(action) === false || ((maybe.has(action) || partly.has(action)) && 'cond')
  /** 이 작업들을 다 할 수 있는 묶음만 남긴다. 조건이 붙어야 되는 작업이 하나라도 있으면 조건부다. */
  const doableOf = (table) => table.map((row) => ({ ...row, each: row.needs.map(does) }))
    .filter((row) => row.each.every(Boolean)).map(({ each, ...row }) => ({ ...row, conditional: !!row.isUnsure || each.includes('cond') }))
  const runs = doableOf(RUNS), reuses = doableOf(REUSES)
  /** 이 Role을 넘겨서 실행할 수 있는 서비스: [{ service, conditional }] */
  const passTo = (role) => {
    const mine = runs.filter((r) => trustsService(role, r.service))
    const { allowed, against } = mine.length ? ruling('iam:PassRole', role.arn) : { allowed: [] }
    return [...new Set(mine.map((r) => r.service))].map((service) => {
      const names = [service, ...list(PASSED_AS[service])]
      // 이 서비스로 넘길 때 걸리는 Deny만 본다
      const blocks = allowed.length ? against.map((x) => ({ on: x.on, how: names.map((n) => passedAs(x.condition, n)) })).filter((x) => x.how.some(Boolean)) : []
      if (blocks.some((x) => x.on === true && x.how.every((h) => h === 'yes'))) return null
      const how = allowed.flatMap((x) => names.map((n) => passedAs(x.condition, n)).map((h) => h === 'yes' && (x.on === 'cond' || blocks.length) ? 'cond' : h))
      return how.some(Boolean) && { service, conditional: !how.includes('yes') || mine.every((r) => r.service !== service || r.conditional) }
    }).filter(Boolean)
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
    ? [...new Set((only.length ? only : [...maybe.keys()]).flatMap((a) => Object.values(maybe.get(a)).flatMap(Object.keys)))].filter((k) => k !== PARTLY) : null
  return { can, passTo, reuse, allows, scopes, anywhere, maybe, partly, broad, admin, ifCondition, denies }
}
