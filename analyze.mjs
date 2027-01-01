// 읽은 IAM 데이터로 누가 무엇을 할 수 있고 어디까지 이어지는지 계산해 위험 항목을 만든다. AWS를 부르지 않는다.
import { whoCan } from '@actsecurity/iam-lens'
import { CONFIG, DATA, SECRETS, blast, files, reads, readsText, takes } from './exposure.mjs'
import { findFixes } from './fixes.mjs'
import { ANY_NAME, ESCALATE, conditionOf, coversAll, details, fields, list, overlap, permissions } from './permissions.mjs'
import { clientFor } from './organization.mjs'
import { TEXT, asIs, joined, say } from './text.mjs'
import { irsaOf, openTrust } from './trust.mjs'

const day = 864e5
const powersOf = (p) => p.admin ? ['admin'] : [
  p.broad && 'broad',
  ESCALATE.some((a) => p.anywhere.has(a)) && 'escalate',
  p.ifCondition && !ESCALATE.some((a) => p.anywhere.has(a)) && 'admin-cond',
  p.anywhere.has('iam:PassRole') && 'passrole',
  SECRETS.some((a) => p.anywhere.has(a)) && 'secrets',
  // 조건이 맞을 때만 읽는 것은 '조건이 맞을 때 관리자'에 이미 들어 있으면 따로 내지 않는다
  reads(p, DATA).some((r) => r.how === 'yes' || !p.ifCondition) && 'data',
  reads(p, CONFIG).some((r) => r.how === 'yes' || !p.ifCondition) && 'config-secrets',
].filter(Boolean)
/** 권한마다 [보통, 컴퓨트에 붙어 있거나 조건 없이 열려 있을 때]의 위험도. 여기 없으면 관리자에 가까운 권한이다. */
const LEVEL = { secrets: ['medium', 'medium'], data: ['medium', 'high'], 'config-secrets': ['low', 'medium'] }

// 화면에 나오는 순서. 이름과 설명은 text.json의 rule.*
const ORDER = [
  'key-root', 'policy-unread',
  'power-admin', 'power-admin-cond', 'power-broad', 'power-secrets', 'power-data', 'power-config-secrets',
  'path-admin', 'power-raise', 'power-escalate', 'power-passrole',
  'trust-anyone', 'trust-external', 'trust-github', 'trust-oidc', 'trust-eks', 'trust-external-cond',
  'many-callers', 'key-old', 'unused',
]
export const RULES = Object.fromEntries(ORDER.map((r) => [r, { title: TEXT[`rule.${r}.title`], why: TEXT[`rule.${r}.why`], tag: TEXT[`rule.${r}.tag`] }]))
/** 어느 쪽이든 관리자가 된다는 뜻인 기준 */
export const ADMIN_RULES = ['power-admin', 'power-raise', 'power-escalate', 'power-admin-cond', 'path-admin']
const KEY_DAYS = 90 // AWS Security Hub의 IAM.3 기준
const tail = (id) => `…${id.slice(-4)}`
const accountOf = (p) => /^\d{12}$/.test(p) ? p : p.split(':')[4]
export const computeName = (c) => {
  const name = c.name === '*' ? say('compute.all-pods') : c.name
  return c.note ? joined([name, ' (', say(`compute.${c.note}`), ')'], '') : typeof name === 'string' ? asIs(name) : name
}

/**
 * 계정들의 위험을 계산한다. client와 configs는 저장한 IAM 데이터를 읽는 iam-lens 쪽 창구이고, 나머지는 읽기 단계가 모은 것이다.
 * compute와 lost에는 계산하며 알게 된 것(IRSA 파드, 못 읽은 assume)을 더한다. 여러 번 불러도 같은 것을 두 번 더하지 않는다.
 */
export async function analyze({ client, configs, accounts, read, compute, lost, unread, keysOf, assumed, rootKeys, why }) {
  const notRead = []
  const own = new Set(accounts.map((a) => a.id))
  const principals = []
  const perms = new Map()
  const raw = new Map() // 사용자·Role ARN → { x: 원본, groups: 속한 그룹, all: 그 계정의 그룹 전체 }
  const versions = new Map() // 고객 관리형 정책 ARN → 버전 수
  for (const g of read.filter(Boolean)) for (const p of g.Policies) versions.set(p.Arn, p.PolicyVersionList.length)
  for (const g of read.filter(Boolean)) for (const x of [...g.UserDetailList, ...g.RoleDetailList]) {
    const p = await permissions(clientFor(client, x.Arn), x.Arn)
    const node = {
      arn: x.Arn, type: x.RoleName ? 'role' : 'user', name: x.RoleName ?? x.UserName, account: x.Arn.split(':')[4],
      serviceLinked: x.Path.startsWith('/aws-service-role/'), created: x.CreateDate, lastUsed: x.RoleLastUsed?.LastUsedDate,
      policies: [...x.AttachedManagedPolicies.map((a) => ({ name: a.PolicyName })), ...(x.RolePolicyList ?? x.UserPolicyList ?? []).map((a) => ({ name: a.PolicyName, inline: true }))],
      groups: x.GroupList, boundary: x.PermissionsBoundary?.PermissionsBoundaryArn,
      keys: x.RoleName ? undefined : keysOf.get(`${x.Arn.split(':')[4]}/${x.UserName}`),
      trusts: [], powers: powersOf(p), files: files(p), can: p.admin ? [] : p.can, denies: p.denies, recent: assumed[x.Arn],
    }
    for (const st of x.RoleName ? list(x.AssumeRolePolicyDocument.Statement) : []) {
      if (st.Effect !== 'Allow') continue
      for (const [kind, who] of st.Principal === '*' ? [['AWS', '*']] : Object.entries(st.Principal ?? {}))
        for (const w of list(who)) node.trusts.push({ kind, who: w, condition: conditionOf(st) })
    }
    // IRSA는 신뢰 정책에 적힌 서비스 어카운트가 곧 이 Role을 쓰는 컴퓨트다
    for (const irsa of node.trusts.map(irsaOf).filter(Boolean)) for (const name of irsa.names) {
      const id = `EKS:${node.account}:${irsa.region}:${irsa.cluster}:${name}:${node.name}`
      if (!compute.some((c) => c.id === id)) compute.push({ id, type: 'EKS', name, account: node.account, region: irsa.region, role: x.Arn })
    }
    perms.set(x.Arn, p)
    raw.set(x.Arn, { x, groups: g.GroupDetailList.filter((y) => list(x.GroupList).includes(y.GroupName)), all: g.GroupDetailList })
    principals.push(node)
  }
  // 역할 → 역할: 신뢰 정책과 호출자 권한을 모두 따진다
  const hops = []
  for (const r of principals.filter((p) => p.trusts.some((t) => t.kind === 'AWS'))) {
    await whoCan(configs, 'aws', { resource: r.arn, resourceAccount: r.account, actions: ['sts:AssumeRole'], workerThreads: 0 })
      .then((w) => list(w.allowed).forEach((a) => principals.some((p) => p.arn === a.principal) && a.principal !== r.arn &&
        hops.push({ how: 'assume', from: a.principal, to: r.arn, conditional: !!a.conditions })), (e) => {
        notRead.push({ account: r.account, what: say('miss.callers', { name: r.name }), reason: why(e) })
        for (const a of accounts) (lost[a.id] ??= new Set()).add('assume')
      })
  }

  for (const p of principals.filter((p) => !p.serviceLinked && !p.powers.includes('admin')))
    for (const r of principals.filter((r) => r.type === 'role' && r.account === p.account && r !== p))
      for (const { service, conditional } of perms.get(p.arn).passTo(r)) hops.push({ how: 'pass', service, from: p.arn, to: r.arn, conditional })
  // 이미 돌고 있는 컴퓨트에 들어가 그 Role을 얻는 길. 같은 Role을 쓰는 컴퓨트가 많으면 가장 쉬운 하나만 남긴다.
  for (const p of principals.filter((p) => !p.serviceLinked && !p.powers.includes('admin'))) {
    const best = new Map()
    for (const c of compute.filter((c) => c.account === p.account && c.role && c.role !== p.arn && perms.has(c.role))) {
      const way = takes(perms.get(p.arn), c)
      if (way && !(best.get(c.role)?.conditional <= way.conditional)) best.set(c.role, { how: 'compute', ...way, compute: c.id, from: p.arn, to: c.role })
    }
    hops.push(...best.values())
  }
  // 읽지 않는 리소스(CodeBuild 프로젝트, SageMaker 노트북 등)는 어떤 Role을 쓰는지 모른다. 그 서비스를 신뢰하는 Role이면 쓸 수도 있다고 본다.
  const linked = new Set(hops.map((h) => `${h.from} ${h.to}`))
  const spare = [] // 더 쉬운 길이 있어서 화면에는 안 보이는 길. 그 길을 끊으면 이리로 돌아갈 수 있다.
  for (const p of principals.filter((p) => !p.serviceLinked && !p.powers.includes('admin')))
    for (const r of principals.filter((r) => r.type === 'role' && r.account === p.account && r !== p)) {
      const way = perms.get(p.arn).reuse(r)
      if (way) (linked.has(`${p.arn} ${r.arn}`) ? spare : hops).push({ how: 'reuse', ...way, from: p.arn, to: r.arn, conditional: true })
    }

  // ---------- 대상이 좁아도 관리자가 되는 길 ----------
  const templatesOf = new Map(await Promise.all(ESCALATE.map(async (a) => [a, (await details(a))?.templates ?? ['*']])))
  const defaultDocs = new Map(read.filter(Boolean).flatMap((g) => g.Policies.map((p) => [p.Arn, p.PolicyVersionList.find((v) => v.IsDefaultVersion)?.Document])))
  /**
   * 이 정책들이 IAM을 마음대로 바꾸게 해 주는가: false(조건 없이) | true(조건이 맞을 때) | undefined(아님).
   * 구성원이 없는 그룹과 권한 경계는 iam-lens로 계산할 주체가 없어서 정책 내용으로 판단한다.
   */
  function grantsIam(documents, arn) {
    const found = ESCALATE.map((action) => permits(documents, action, templatesOf.get(action), arn)).filter((x) => x !== undefined)
    return found.length ? found.every(Boolean) : undefined
  }
  /** 이 정책들이 targets 가운데 하나를 전부 덮으며 그 작업을 허용하는가: false(조건 없이) | true(조건이 맞을 때) | undefined(아님) */
  function permits(documents, action, targets, arn) {
    const statements = documents.flatMap((d) => list(d?.Statement))
    const covers = (r, t, strict) => coversAll(arn.includes(':user/') ? r.replace(/\$\{aws:username\}/gi, arn.split('/').at(-1)) : r, t, arn, strict)
    const covering = (effect) => statements.filter((st) => st.Effect === effect
      && list(st.Action ?? st.NotAction).some((a) => overlap(a.toLowerCase(), action.toLowerCase())) === !!st.Action
      && targets.some((t) => st.NotResource ? !list(st.NotResource).some((r) => covers(r, t, effect === 'Allow')) : list(st.Resource).some((r) => covers(r, t, effect === 'Deny'))))
    const [allowed, denied] = [covering('Allow'), covering('Deny')]
    return !allowed.length || denied.some((st) => !conditionOf(st)) ? undefined : denied.length > 0 || allowed.every(conditionOf)
  }
  /** 사용자·Role·그룹에 붙은 정책 문서 전부 */
  const documentsOf = (owners) => owners.flatMap((x) => [...x.AttachedManagedPolicies.map((a) => defaultDocs.get(a.PolicyArn)), ...list(x.RolePolicyList ?? x.UserPolicyList ?? x.GroupPolicyList).map((p) => p.PolicyDocument)])
  const groupGrants = (g) => grantsIam(documentsOf([g]), g.Arn)
  /** 권한 경계를 떼거나 바꾸는 방법: [작업, 대상, 확신할 수 없는가] */
  const unlocks = (to, boundary) => [
    ...['Delete', 'Put'].map((verb) => [`iam:${verb}${to.type === 'role' ? 'Role' : 'User'}PermissionsBoundary`, to.arn]),
    ...(boundary.includes('::aws:policy/') ? [] : [['iam:CreatePolicyVersion', boundary], ...(versions.get(boundary) > 1 ? [['iam:SetDefaultPolicyVersion', boundary, true]] : [])]),
  ]
  /** p가 to의 정책을 바꿀 수 있는 작업들: [작업, 조건부인가] */
  function changesTo(p, to) {
    const { allows } = perms.get(p.arn)
    const { x, groups, all } = raw.get(to.arn)
    const found = []
    const check = (actions, target, unsure) => { for (const a of actions) { const c = allows(a, target); if (c) found.push([a, unsure || c.every(Boolean)]) } }
    const boundary = x.PermissionsBoundary?.PermissionsBoundaryArn
    if (boundary && defaultDocs.has(boundary)) {
      const limit = [defaultDocs.get(boundary)]
      const own = documentsOf([x, ...groups])
      // 자기 정책이 이미 관리자급이면 경계만 떼도 관리자가 된다
      const afterwards = grantsIam(own, to.arn)
      if (afterwards !== undefined) for (const [a, target, unsure] of unlocks(to, boundary)) check([a], target, unsure || afterwards)
      // 권한 경계가 IAM 변경을 막으면 정책을 붙여도 관리자가 되지 않는다. 경계를 뗄 수 있거나, 떼는 권한을 자기 정책에 적어 넣을 수 있으면 막지 못한다.
      const denied = own.map((d) => ({ Statement: list(d?.Statement).filter((st) => st.Effect === 'Deny') }))
      const isCapped = grantsIam(limit, to.arn) === undefined && !unlocks(to, boundary).some(([a, target]) => allows(a, target) || permits([...limit, ...denied], a, [target], to.arn) !== undefined)
      if (isCapped) return found.sort((a, b) => a[1] - b[1])[0]
    }
    check(to.type === 'role' ? ['iam:AttachRolePolicy', 'iam:PutRolePolicy'] : ['iam:AttachUserPolicy', 'iam:PutUserPolicy'], to.arn)
    for (const g of groups) check(['iam:AttachGroupPolicy', 'iam:PutGroupPolicy'], g.Arn)
    for (const a of [x, ...groups].flatMap((y) => y.AttachedManagedPolicies.map((m) => m.PolicyArn)).filter((a) => !a.includes('::aws:policy/'))) {
      check(['iam:CreatePolicyVersion'], a)
      if (versions.get(a) > 1) check(['iam:SetDefaultPolicyVersion'], a, true) // 옛 버전의 권한이 더 강할 때만 뜻이 있다
    }
    if (to.type === 'user') for (const g of all) {
      const changes = ['iam:AttachGroupPolicy', 'iam:PutGroupPolicy'].map((a) => allows(a, g.Arn)).filter(Boolean)
      const grants = [groupGrants(g), ...changes.map((c) => c.every(Boolean))].filter((x) => x !== undefined)
      if (grants.length) check(['iam:AddUserToGroup'], g.Arn, grants.every(Boolean))
    }
    return found.sort((a, b) => a[1] - b[1])[0]
  }
  /** 새 Role이나 사용자를 만들어 관리자로 쓸 수 있는가: [작업, 조건부인가] */
  function createsAdmin(p) {
    const { allows, scopes } = perms.get(p.arn)
    const found = []
    for (const [type, make, ...needs] of [
      ['role', 'iam:CreateRole', ['iam:AttachRolePolicy', 'iam:PutRolePolicy']],
      ['user', 'iam:CreateUser', ['iam:AttachUserPolicy', 'iam:PutUserPolicy'], ['iam:CreateAccessKey', 'iam:CreateLoginProfile']],
    ]) {
      if (!allows(make)) continue
      // 정책에 적힌 이름 규칙을 모두 따르는 새 이름을 지어 보고, 그 이름에 필요한 작업이 다 되는지 본다
      const names = [make, ...needs.flat()].flatMap(scopes).flatMap((c) => c.except ? [] : c.resources).map((r) => fields(r)[5].replace(/\$\{[^}]*\}/g, '*'))
      const joined = names.flatMap((a) => names.map((b) => a.split('*')[0] + '*' + b.split('*').at(-1)))
      for (const name of new Set([`${type}/*`, ...names, ...joined])) {
        const arn = `arn:${p.arn.split(':')[1]}:iam::${p.account}:${name.replaceAll('*', ANY_NAME)}`
        if (!name.startsWith(`${type}/`) || raw.has(arn)) continue
        const each = [[make], ...needs].map((actions) => actions.map((a) => allows(a, arn)).filter(Boolean))
        if (each.every((cs) => cs.length)) found.push([make, each.some((cs) => cs.every((c) => c.every(Boolean)))])
      }
    }
    return found.sort((a, b) => a[1] - b[1])[0]
  }
  // 대상이 좁은 IAM 변경 권한이 있는 주체만 본다. 대상 제한이 없으면 이미 'IAM 정책 무제한 변경'이다.
  const strongest = new Map() // 관리자이거나 관리자가 될 수 있는 주체 → 조건부인가
  for (const p of principals) if (['admin', 'escalate'].some((w) => p.powers.includes(w))) strongest.set(p.arn, false)
  const alone = new Set(strongest.keys()) // 다른 주체를 거치지 않고 혼자서 관리자가 되는 주체
  const weak = new Map(principals.filter((p) => p.powers.includes('escalate')).map((p) => [p.arn, ESCALATE.filter((a) => perms.get(p.arn).anywhere.has(a))]))
  const edits = [] // { from, to, action, conditional }: from이 to의 정책을 바꿔 권한을 올릴 수 있다
  for (const p of principals.filter((p) => !p.serviceLinked && !strongest.has(p.arn) && (raw.get(p.arn).x.PermissionsBoundary || ESCALATE.some((a) => perms.get(p.arn).scopes(a).length)))) {
    const { allows } = perms.get(p.arn)
    for (const to of principals.filter((to) => to.account === p.account && !to.serviceLinked)) {
      const edit = changesTo(p, to)
      if (edit) edits.push({ from: p.arn, to: to.arn, action: edit[0], conditional: edit[1] })
      if (to === p) continue
      // 신뢰 정책을 바꾸거나 새 키·비밀번호를 만들면 그 주체가 된다. 비밀번호는 이미 있는지 모르므로 조건부로 본다.
      const take = (to.type === 'role' ? ['iam:UpdateAssumeRolePolicy'] : ['iam:CreateAccessKey', 'iam:CreateLoginProfile', 'iam:UpdateLoginProfile'])
        .map((action) => ({ action, conditions: allows(action, to.arn) })).filter((t) => t.conditions)
        .map((t) => ({ action: t.action, conditional: t.action.endsWith('LoginProfile') || t.conditions.every(Boolean) })).sort((a, b) => a.conditional - b.conditional)[0]
      if (take) hops.push({ how: 'iam', action: take.action, from: p.arn, to: to.arn, conditional: take.conditional })
    }
  }
  const hopsFrom = Object.groupBy(hops, (h) => h.from)
  /** 이어진 연결을 따라 넘어갈 수 있는 주체 전부 */
  function reachable(start, allowConditional) {
    const seen = new Set([start])
    for (const arn of seen) for (const h of list(hopsFrom[arn])) if (allowConditional || !h.conditional) seen.add(h.to)
    return seen
  }
  const raised = {} // ARN → 근거
  const shortName = (arn) => arn.split('/').at(-1)
  function raise(p, evidence, isConditional) {
    raised[p.arn] = evidence
    strongest.set(p.arn, isConditional)
    p.powers = [...p.powers.filter((w) => w !== 'admin-cond'), isConditional ? 'admin-cond' : 'raise']
  }
  /** p가 넘어갈 수 있는 주체들끼리 정책을 바꿔 줄 수 있는 관계 하나. 자기가 직접 바꾸는 것부터. */
  function editWithin(p, allowConditional) {
    if (!edits.length) return
    const mine = reachable(p.arn, allowConditional)
    const first = (e) => (e.from === p.arn ? 0 : 2) + (e.to === p.arn ? 0 : 1)
    return edits.filter((e) => mine.has(e.from) && mine.has(e.to) && (allowConditional || !e.conditional)).sort((a, b) => first(a) - first(b))[0]
  }
  const undecided = () => principals.filter((p) => !strongest.has(p.arn) && !p.serviceLinked)
  const editText = (p, e) => say(e.from === p.arn ? 'evidence.edit' : 'evidence.edit-from', { from: shortName(e.from), action: e.action, target: e.to === p.arn ? say('evidence.self') : shortName(e.to) })
  for (const p of undecided()) {
    const made = createsAdmin(p)
    const { ifCondition } = perms.get(p.arn)
    if (made || ifCondition) alone.add(p.arn)
    if (made && !ifCondition) weak.set(p.arn, [made[0]])
    for (const allowConditional of [false, true]) {
      const edit = editWithin(p, allowConditional)
      if (allowConditional && ifCondition) raise(p, ifCondition.length ? say('evidence.condition-keys', { keys: ifCondition.join(', ') }) : say('evidence.partly'), true)
      else if (edit?.from === p.arn) raise(p, editText(p, edit), allowConditional)
      else if (made?.[1] === allowConditional) raise(p, say('evidence.creates', { action: made[0] }), allowConditional)
      else continue
      break
    }
  }
  /** 관리자(또는 관리자가 될 수 있는 주체)까지 가장 짧은 경로 */
  function pathToAdmin(start, orConditional = true) {
    for (const allowConditional of orConditional ? [false, true] : [false]) {
      const seen = new Set([start])
      let paths = [[]]
      while (paths.length) {
        const next = []
        for (const path of paths) for (const h of list(hopsFrom[path.at(-1)?.to ?? start])) {
          if (seen.has(h.to) || (h.conditional && !allowConditional)) continue
          seen.add(h.to)
          if (strongest.has(h.to) && (allowConditional || !strongest.get(h.to))) return [...path, h]
          next.push([...path, h])
        }
        paths = next
      }
    }
  }

  // 넘어간 Role 하나로 다른 하나를 바꾸는 길. 관리자까지 이어진 경로로는 나오지 않는다.
  for (const p of undecided()) {
    const [edit, isConditional] = [false, true].map((c) => [editWithin(p, c), c]).find(([e]) => e) ?? []
    // 조건이 맞을 때만 가는 경로가 있다고 조건 없이 되는 길을 가리면 안 된다
    if (edit && !pathToAdmin(p.arn, isConditional)) raise(p, editText(p, edit), isConditional)
  }

  /** 다른 권한을 얻는 길: 가장 센 것부터 */
  function movesOf(p) {
    if (p.powers.includes('admin')) return [{ what: 'blast.is-admin', how: 'yes' }]
    const how = (conditional) => conditional ? 'cond' : 'yes'
    const [sure, all] = [false, true].map((c) => reachable(p.arn, c).size - 1)
    return [
      strongest.has(p.arn) && { what: 'blast.becomes-admin', how: how(strongest.get(p.arn)) },
      p.path && { what: 'blast.path', n: p.path.length, how: how(p.path.some((h) => h.conditional)) },
      sure && { what: 'blast.reach', n: sure, how: 'yes' },
      all > sure && { what: 'blast.reach', n: all - sure, how: 'cond' },
    ].filter(Boolean)
  }

  const findings = []
  for (const p of principals) {
    if (p.serviceLinked && !unread.has(p.arn)) continue
    // key는 지난 점검과 비교하는 이름이라 언어가 바뀌어도 같아야 한다. 번역하는 근거에는 key를 따로 준다.
    const add = (severity, rule, evidence, key = evidence) => findings.push({ id: `${rule}|${p.arn}|${key ?? ''}`, severity, rule, principal: p.arn, text: RULES[rule].title, evidence: typeof evidence === 'string' ? asIs(evidence) : evidence })
    // 조건이 맞을 때만 관리자인 주체는 조건 없이 가는 길이 있을 때만 경로를 보여 준다
    if (strongest.get(p.arn) !== false) p.path = pathToAdmin(p.arn, !strongest.has(p.arn))
    // 마지막 주체가 조건이 맞을 때만 관리자면 마지막 단계도 조건부다
    if (p.path && strongest.get(p.path.at(-1).to)) p.path = [...p.path.slice(0, -1), { ...p.path.at(-1), conditional: true }]
    const { x, groups } = raw.get(p.arn)
    p.blast = blast(perms.get(p.arn), { moves: movesOf(p), documents: documentsOf([x, ...groups]), boundary: x.PermissionsBoundary && defaultDocs.get(x.PermissionsBoundary.PermissionsBoundaryArn),
      own, lost: lost[p.account] ?? new Set(), hasLostAccount: read.some((g) => !g), isUnread: unread.has(p.arn) })
    const attached = compute.filter((c) => c.role === p.arn)
    const servers = attached.length ? say('evidence.compute', { names: joined(attached.map(computeName), ', ') }) : undefined
    const outside = p.trusts.filter((t) => t.kind === 'AWS' && t.who !== '*' && !own.has(accountOf(t.who)))
    const strong = p.path || strongest.has(p.arn) || p.powers.includes('broad')
    const opened = new Map(p.trusts.map((t) => [t, openTrust(t)]).filter(([, o]) => o))
    const open = opened.size > 0 || outside.some((t) => !t.condition) || p.trusts.some((t) => t.who === '*' && !t.condition)
    if (unread.has(p.arn)) add('high', 'policy-unread', unread.get(p.arn))
    for (const w of p.powers) {
      const read = { data: DATA, 'config-secrets': CONFIG }[w]
      const { onlyIf, text } = read ? readsText(perms.get(p.arn), read) : {}
      const cause = text ?? (['raise', 'admin-cond'].includes(w) ? raised[p.arn] : undefined)
      const [usual, exposed] = LEVEL[w] ?? ['medium', 'high']
      add(!onlyIf && (attached.length || open) ? exposed : usual, `power-${w}`, cause || servers ? joined([cause, servers].filter(Boolean), ' · ') : undefined, '')
      // 이 가운데 무엇이 되는지는 문구에 없어서 따로 적는다
      const any = { secrets: SECRETS, escalate: ESCALATE }[w]?.filter((a) => perms.get(p.arn).anywhere.has(a))
      if (any) findings.at(-1).actions = any
    }
    if (p.path) add(attached.length || open ? 'high' : 'medium', 'path-admin', say(p.path.some((h) => h.conditional) ? 'evidence.steps-cond' : 'evidence.steps', { n: p.path.length }), '')
    for (const t of p.trusts) {
      if (t.who === '*') add(t.condition ? 'medium' : 'high', 'trust-anyone', say(t.condition ? 'evidence.conditional' : 'evidence.open'), t.condition ? 'conditional' : 'open')
      else if (outside.includes(t)) add(!t.condition ? (strong ? 'high' : 'medium') : strong ? 'medium' : 'low', t.condition ? 'trust-external-cond' : 'trust-external', t.who)
      else if (opened.has(t)) {
        const { rule, evidence } = opened.get(t)
        // 인터넷의 누구나 쓰는 제공자는 권한과 관계없이 급하다. EKS는 클러스터 안에서만 열린 것이다.
        add(rule !== 'trust-eks' || strong ? 'high' : 'medium', rule, evidence, t.who)
      }
    }
    const callers = new Set(hops.filter((h) => h.how === 'assume' && h.to === p.arn).map((h) => h.from)).size
    if (callers >= 5) add(strong ? 'medium' : 'low', 'many-callers', say('evidence.callers', { n: callers }), '')
    if (p.type === 'role' && Date.now() - new Date(p.created) > 90 * day && !(Date.now() - new Date(p.lastUsed ?? 0) < 90 * day))
      add('low', 'unused', p.lastUsed ? say('evidence.last-used', { date: p.lastUsed.slice(0, 10) }) : say('evidence.never-used'), '')
    for (const k of p.keys ?? []) if (k.active && Date.now() - new Date(k.created) > KEY_DAYS * day)
      add('medium', 'key-old', joined([say('evidence.key-age', { key: tail(k.id), n: Math.floor((Date.now() - new Date(k.created)) / day) }), k.lastUsed ? say('evidence.last-used', { date: k.lastUsed.slice(0, 10) }) : k.lastUsed === null ? say('evidence.never-used') : say('evidence.use-unread')], ' · '), tail(k.id))
  }
  // 신뢰 정책이 외부에 조건 없이 열린 Role. EKS는 클러스터 안에서만 열린 것이라 뺀다.
  const entrances = [...new Set(findings.filter((f) => ['trust-external', 'trust-github', 'trust-oidc'].includes(f.rule) || (f.rule === 'trust-anyone' && f.id.endsWith('|open'))).map((f) => f.principal))]
  // 같은 계정의 신뢰 정책에 주체가 직접 적혀 있으면 assume 권한이 없어도 넘어간다
  const isDirect = (h) => h.how === 'assume' && accountOf(h.from) === accountOf(h.to) && principals.find((p) => p.arn === h.to).trusts.some((t) => t.kind === 'AWS' && [h.from, '*'].includes(t.who))
  const fixFirst = findFixes({ principals, hops: [...hops, ...spare].map((h) => isDirect(h) ? { ...h, direct: true } : h), edits, strong: alone, weak, entrances,
    sure: new Set(principals.filter((p) => strongest.get(p.arn) === false || p.path?.every((h) => !h.conditional)).map((p) => p.arn)) })
  // 루트 사용자는 정책이 없어 위에서 다루지 않는다. 키가 있을 때만 목록에 넣는다.
  for (const arn of rootKeys) {
    principals.push({ arn, type: 'root', name: 'root', account: arn.split(':')[4], policies: [], trusts: [], powers: ['admin'], can: [], denies: [] })
    findings.push({ id: `key-root|${arn}|`, severity: 'high', rule: 'key-root', principal: arn, text: RULES['key-root'].title })
  }
  return { principals, hops, findings, fixFirst, notRead, raw }
}
