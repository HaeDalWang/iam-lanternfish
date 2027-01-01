// AWS Organizations의 SCP와 RCP를 읽어 iam-lens가 읽을 수 있는 모양으로 저장한다. 무엇이 막히는지는 iam-lens가 계산한다.
import { conditionOf, fields, list, overlap } from './permissions.mjs'

const TYPES = { scps: 'SERVICE_CONTROL_POLICY', rcps: 'RESOURCE_CONTROL_POLICY' }
/** 조직에서 켜지 않은 유형은 아무것도 막지 않는다. 저장해 둔 것이 비어 있으면 iam-lens는 모두 막힌 것으로 본다. */
const NO_POLICY = 'ou-not-checked'
const ALLOW_ALL = { id: 'p-nothing-blocked', document: { Version: '2012-10-17', Statement: [{ Effect: 'Allow', Action: '*', Resource: '*' }] } }

/**
 * 계정마다 루트까지의 OU와 거기 붙은 정책을 읽는다. aws는 organizations 명령 하나를 보내는 함수, each는 여러 개를 동시에 하는 함수다.
 * 한 계정에 걸리는 정책을 하나라도 못 읽으면 그 계정은 failed에 넣는다. 일부만 반영하면 실제로는 막힌 것과 아닌 것이 섞인다.
 */
export async function readOrganization(aws, each, ids) {
  const { Organization: { Id: id, MasterAccountId: manager } } = await aws('describe-organization')
  const { Roots: [root] } = await aws('list-roots')
  const isOn = (type) => list(root.PolicyTypes).some((t) => t.Type === TYPES[type] && t.Status === 'ENABLED')
  const known = new Map()
  const once = (key, make) => known.get(key) ?? known.set(key, make()).get(key)
  const policies = { scps: new Map(), rcps: new Map() }
  /** 이 루트·OU·계정에 직접 붙은 정책의 ID */
  const attached = (target, type) => once(`${type} ${target}`, async () => {
    if (!isOn(type)) { policies[type].set(ALLOW_ALL.id, ALLOW_ALL.document); return [ALLOW_ALL.id] }
    const { Policies } = await aws('list-policies-for-target', '--target-id', target, '--filter', TYPES[type])
    await Promise.all(Policies.map((p) => once(p.Id, async () =>
      policies[type].set(p.Id, JSON.parse((await aws('describe-policy', '--policy-id', p.Id)).Policy.Content)))))
    return Policies.map((p) => p.Id)
  })
  const parentOf = (child) => once(`parent ${child}`, async () => (await aws('list-parents', '--child-id', child)).Parents[0].Id)
  const units = {}, members = {}, failed = new Map(), outside = new Set()
  await each(ids.filter((account) => account !== manager), async (account) => {
    try {
      const read = async (target) => ({ scps: await attached(target, 'scps'), rcps: await attached(target, 'rcps') })
      const ou = await parentOf(account), member = { ou, ...await read(account) }
      for (let unit = ou; unit; unit = units[unit].parent) units[unit] = { ...await read(unit), parent: unit === root.Id ? undefined : await parentOf(unit) }
      members[account] = member
    } catch (e) { failed.set(account, e); if (/ChildNotFound/.test(e.stderr)) outside.add(account) }
  })
  // 정책을 못 읽은 계정과 관리 계정도 조직 안에 있다고 적어 둔다. 빠뜨리면 '조직 밖은 막는다'는 RCP가 막는 것으로 잘못 계산된다.
  const free = { scps: [ALLOW_ALL.id], rcps: [ALLOW_ALL.id] }, others = ids.filter((account) => !members[account] && !outside.has(account))
  if (others.length) {
    for (const type of Object.keys(TYPES)) policies[type].set(ALLOW_ALL.id, ALLOW_ALL.document)
    units[NO_POLICY] = free
  }
  const unchecked = Object.fromEntries(others.map((account) => [account, { ...free, ou: NO_POLICY }]))
  return { id, manager, units, members, unchecked, failed, policies }
}

// 사용자·Role마다 답이 정해지는 조건 키. 그 밖의 조건은 요청할 때 정해진다.
const WHO = {
  'aws:principalarn': (arn) => arn,
  'aws:principalaccount': (arn) => arn.split(':')[4],
  'aws:principalorgid': (_, org) => org,
  'aws:principalisawsservice': () => 'false',
}
const isWho = (key) => key.toLowerCase() in WHO
/** keep에 맞는 조건 키만 남긴다. 남는 것이 없으면 undefined. */
const filterCondition = (condition, keep) => conditionOf({ Condition: Object.fromEntries(Object.entries(condition ?? {})
  .map(([op, keys]) => [op, Object.fromEntries(Object.entries(keys).filter(([key]) => keep(op, key)))]).filter(([, keys]) => Object.keys(keys).length)) })
const withCondition = ({ Condition, ...st }, condition) => ({ ...st, ...(condition && { Condition: condition }) })

/** 조건이 어떻든 늘 막는 것만 남긴다. 조건에 따라 막는 Deny는 빼고, 조건에 따라 허용하는 것은 허용한다고 본다. */
const alwaysBlocked = (document) => ({ ...document, Statement: list(document.Statement).flatMap((st) => {
  const who = filterCondition(st.Condition, (_, key) => isWho(key)), rest = filterCondition(st.Condition, (_, key) => !isWho(key))
  return st.Effect === 'Deny' && rest ? [] : [withCondition(st, who)]
}) })
const isUncertain = (document) => list(document.Statement).some((st) => filterCondition(st.Condition, (_, key) => !isWho(key)))
/** 요청에 따라 막기도 하고 안 막기도 하는 정책이 있는가 */
export const hasConditions = (org) => Object.values(org.policies).some((all) => [...all.values()].some(isUncertain))

/** 모두 허용하는 기본 정책 말고 직접 만든 RCP가 있는가 */
export const hasRcp = (org) => [...org.policies.rcps.values()].some((d) => list(d.Statement).some((st) => st.Effect === 'Deny'))

/** onlyAlways면 늘 막는 것만 저장한다 */
export async function saveOrganization(store, org, { onlyAlways }) {
  const own = ['scps', 'rcps'], arnOf = (type, id) => `arn:aws:organizations::${org.manager}:policy/${org.id}/${type}/${id}`
  const withArns = (target) => ({ ...target, ...Object.fromEntries(own.map((type) => [type, target[type].map((id) => arnOf(type, id))])) })
  const mapValues = (all) => Object.fromEntries(Object.entries(all).map(([k, v]) => [k, withArns(v)]))
  await store.saveOrganizationMetadata(org.id, 'metadata', { id: org.id, rootAccountId: org.manager })
  await store.saveOrganizationMetadata(org.id, 'accounts', mapValues({ ...org.members, ...org.unchecked }))
  await store.saveOrganizationMetadata(org.id, 'ous', mapValues(org.units))
  for (const type of own) for (const [id, document] of org.policies[type]) {
    await store.saveOrganizationPolicyMetadata(org.id, type, id, 'metadata', { arn: arnOf(type, id), name: id })
    await store.saveOrganizationPolicyMetadata(org.id, type, id, 'policy', onlyAlways ? alwaysBlocked(document) : document)
  }
  const { lockId } = await store.getIndex('accounts-to-orgs', {})
  await store.saveIndex('accounts-to-orgs', Object.fromEntries(Object.keys({ ...org.members, ...org.unchecked }).map((account) => [account, org.id])), lockId)
}

/** 이 사용자·Role에서 조건이 맞는가: true | false | undefined(모름) */
function holds(op, key, want, arn, org) {
  const [, kind, not, how] = op.match(/^(Arn|String|Bool)(?:(Not)?(Equals|Like))?(?:IfExists)?$/i) ?? []
  const value = WHO[key.toLowerCase()](arn, org)
  if (!kind || !value || list(want).some((w) => `${w}`.includes('${'))) return undefined
  if (/bool/i.test(kind)) return list(want).some((w) => `${w}`.toLowerCase() === value)
  // ARN 조건은 Equals도 와일드카드를 쓴다. String은 Like만 쓴다.
  const fits = (w) => /arn/i.test(kind) ? fields(w).every((f, i) => overlap(f, fields(value)[i])) : /like/i.test(how) ? overlap(w, value) : w === value
  return list(want).some(fits) !== !!not
}
/** 이 사용자·Role에 걸리는 문장만 남기고, 이미 답이 정해진 조건을 뗀다 */
const forPrincipal = (document, arn, org) => ({ ...document, Statement: list(document.Statement).flatMap((st) => {
  const answers = Object.entries(st.Condition ?? {}).flatMap(([op, keys]) => Object.entries(keys).filter(([key]) => isWho(key)).map(([key, want]) => holds(op, key, want, arn, org)))
  if (answers.includes(false)) return []
  // iam-lens(0.1.214)의 principalCan은 Principal이 없는 Deny를 아무에게도 걸리지 않는 것으로 본다. SCP에는 Principal을 적지 않는다.
  return [{ Principal: '*', ...withCondition(st, filterCondition(st.Condition, (op, key) => !isWho(key) || holds(op, key, st.Condition[op][key], arn, org) === undefined)) }]
}) })
const allowsAll = (st) => st.Effect === 'Allow' && !st.Condition && list(st.Action).includes('*') && list(st.Resource).includes('*')
/**
 * 모두 허용하는 층(FullAWSAccess)은 아무것도 좁히지 않는다. 층마다 모든 작업을 펼쳐 계산하면 몇 배 느려지므로 한 층으로 줄인다.
 * Deny는 어느 층에 있어도 같다.
 */
function simplified(levels) {
  const statements = levels.flatMap((l) => l.policies.flatMap((p) => list(p.policy.Statement)))
  const narrow = levels.filter((l) => !l.policies.some((p) => list(p.policy.Statement).some(allowsAll)))
  const denies = { Version: '2012-10-17', Statement: statements.filter((st) => st.Effect === 'Deny') }
  if (!denies.Statement.length) return narrow
  const [first = { orgIdentifier: levels[0].orgIdentifier, policies: [{ name: 'all', policy: ALLOW_ALL.document }] }, ...rest] = narrow
  return [{ ...first, policies: [...first.policies, { name: 'denies', policy: denies }] }, ...rest]
}
/** iam-lens의 client를 감싸, 조직 정책에서 이 사용자·Role에 걸리는 문장만 보여 준다 */
export function clientFor(client, arn) {
  const narrowed = (method) => async (account) => {
    if (arn.includes(':role/aws-service-role/')) return [] // Service-Linked Role에는 적용되지 않는다
    const org = await client.getOrgIdForAccount(arn.split(':')[4])
    return simplified((await client[method](account)).map((level) => ({ ...level,
      policies: level.policies.map((p) => ({ ...p, policy: forPrincipal(p.policy.policyDocument ?? p.policy, arn, org) })) })))
  }
  return Object.create(client, Object.fromEntries(['getScpHierarchyForAccount', 'getRcpHierarchyForAccount'].map((m) => [m, { value: narrowed(m) }])))
}
