#!/usr/bin/env node
// 여러 AWS 계정의 IAM을 읽어 사람용 map.html, 에이전트용 findings.json·map.json을 만든다.
// AWS 호출은 aws CLI의 읽기 명령뿐이다. 환경변수 값이 응답에 담기는 API(lambda list-functions,
// ecs describe-task-definition)는 부르지 않는다.
import { execFile } from 'node:child_process'
import { existsSync, mkdirSync, readFileSync, readdirSync, writeFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { parseArgs, promisify } from 'node:util'
import { iamActionDetails, iamActionsForService, iamResourceTypeDetails, iamServiceKeys } from '@actsecurity/iam-data'
import { getCollectClient, loadCollectConfigs, principalCan, whoCan } from '@actsecurity/iam-lens'
// ponytail: iam-collect 내부 파일을 직접 부른다. 버전을 올릴 때 이 두 줄이 깨질 수 있다.
const collect = new URL('./node_modules/@actsecurity/iam-collect/dist/esm/', import.meta.url)
const { AuthorizationDetailsSync } = await import(new URL('syncs/iam/authorizationDetails.js', collect))
const { createStorageClient } = await import(new URL('persistence/util.js', collect))

const { values: opt } = parseArgs({
  options: {
    profiles: { type: 'string', default: 'default' },
    regions: { type: 'string', default: 'ap-northeast-2,us-east-1' },
    out: { type: 'string', default: 'out' },
  },
})
const run = promisify(execFile)
const day = 864e5
const list = (v) => (v == null ? [] : Array.isArray(v) ? v : [v])
const aws = async (profile, region, ...args) =>
  JSON.parse((await run('aws', [...args, '--profile', profile, '--region', region, '--output', 'json'], { maxBuffer: 2 ** 30 })).stdout || 'null')
/** 빈 Condition({} 또는 {"StringEquals": {}})은 조건이 없는 것과 같다 */
const conditionOf = (st) => Object.values(st.Condition ?? {}).some((keys) => Object.keys(keys).length) ? st.Condition : undefined
const why = (e) => String(e.stderr || e.message).trim().split('\n').at(-1).slice(0, 200)

// ---------- 1. 읽기 ----------
const regions = opt.regions.split(',')
const notRead = []
const compute = []
const accounts = []
const assumed = {} // 역할 ARN → 최근 7일 { service, other, who }
const CAP = 2000
const unread = new Map() // 정책 내용을 못 읽은 사용자·Role → 정책 이름
const outRoot = resolve(opt.out)
const dir = join(outRoot, new Date().toISOString().slice(0, 19).replaceAll(':', ''))
mkdirSync(dir, { recursive: true, mode: 0o700 })
// iam-collect는 저장할 때만 경로를 소문자로 바꾼다. 경로에 대문자가 있으면 리눅스에서 계정 목록이 비므로 소문자 상대 경로를 쓴다.
process.chdir(dir)
const storage = { type: 'file', path: 'iam-data' }
const store = createStorageClient(storage, 'aws', true)
const cache = new URL('./cache/', import.meta.url).pathname
mkdirSync(cache, { recursive: true })
const enc = (d) => d && encodeURIComponent(JSON.stringify(d))

/** AWS 관리형 정책의 한 버전은 내용이 바뀌지 않으므로 받아 두고 계속 쓴다 */
async function managedPolicy(profile, p) {
  const file = join(cache, `${p.Arn.split(':policy/')[1].replaceAll('/', '_')}.${p.DefaultVersionId}.json`)
  if (existsSync(file)) return JSON.parse(readFileSync(file, 'utf8'))
  const doc = (await aws(profile, regions[0], 'iam', 'get-policy-version', '--policy-arn', p.Arn, '--version-id', p.DefaultVersionId)).PolicyVersion.Document
  writeFileSync(file, JSON.stringify(doc))
  return doc
}

async function readAccount(profile) {
  const id = (await aws(profile, regions[0], 'sts', 'get-caller-identity')).Account
  const miss = (what, reason) => notRead.push({ account: id, what, reason })
  const alias = await aws(profile, regions[0], 'iam', 'list-account-aliases').then((r) => r.AccountAliases[0], () => undefined)
  // AWS 관리형 정책까지 한 번에 받으면 옛 버전이 모두 딸려 와 50MB가 넘는다. 현재 버전만 따로 받는다.
  const [g, managed] = await Promise.all([
    aws(profile, regions[0], 'iam', 'get-account-authorization-details', '--filter', 'User', 'Role', 'Group', 'LocalManagedPolicy'),
    aws(profile, regions[0], 'iam', 'list-policies', '--scope', 'AWS', '--query', 'Policies[].{Arn:Arn,PolicyName:PolicyName,DefaultVersionId:DefaultVersionId}'),
  ])
  const used = new Set([...g.UserDetailList, ...g.GroupDetailList, ...g.RoleDetailList].flatMap((x) =>
    [...x.AttachedManagedPolicies.map((p) => p.PolicyArn), x.PermissionsBoundary?.PermissionsBoundaryArn]))
  const queue = managed.filter((p) => used.has(p.Arn))
  await Promise.all(Array.from({ length: 8 }, async () => {
    for (let p; (p = queue.pop());) {
      const Document = await managedPolicy(profile, p).catch(() => null) // 못 받으면 아래에서 '권한 계산 불가'가 된다
      if (Document) g.Policies.push({ ...p, PolicyVersionList: [{ VersionId: p.DefaultVersionId, IsDefaultVersion: true, Document }] })
    }
  }))
  await Promise.all(regions.map(async (region) => {
    const add = (type, name, role) => compute.push({ id: `${type}:${id}:${region}:${name}`, type, name, account: id, region, role })
    await aws(profile, region, 'ec2', 'describe-instances', '--query',
      'Reservations[].Instances[].{id:InstanceId,p:IamInstanceProfile.Arn,n:Tags[?Key==`Name`]|[0].Value,s:State.Name}')
      .then((r) => r.forEach((i) => {
        const role = g.RoleDetailList.find((x) => x.InstanceProfileList.some((p) => p.Arn === i.p))
        if (i.s !== 'terminated') add('EC2', i.n ? `${i.n} (${i.id})` : i.id, role?.Arn)
      }), (e) => miss(`EC2 ${region}`, why(e)))
    for (const event of ['AssumeRole', 'AssumeRoleWithWebIdentity', 'AssumeRoleWithSAML'])
      await aws(profile, region, 'cloudtrail', 'lookup-events', '--lookup-attributes', `AttributeKey=EventName,AttributeValue=${event}`,
        '--start-time', new Date(Date.now() - 7 * day).toISOString(), '--max-items', `${CAP}`, '--query', 'Events[].CloudTrailEvent')
        .then((r) => {
          for (const e of list(r).map(JSON.parse)) {
            const role = e.requestParameters?.roleArn
            if (!role || e.errorCode) continue
            const c = (assumed[role] ??= { service: 0, other: 0, who: {} })
            const u = e.userIdentity
            if (u.type === 'AWSService') { c.service++; continue }
            const who = u.sessionContext?.sessionIssuer?.arn ?? u.arn ?? u.userName ?? u.accountId ?? u.type
            c.other++
            c.who[who] = (c.who[who] ?? 0) + 1
          }
          if (list(r).length >= CAP) miss(`${event} 기록 ${region}`, `최근 ${CAP}건까지만 셈`)
        }, (e) => miss(`${event} 기록 ${region}`, why(e)))
    const recording = await aws(profile, region, 'configservice', 'describe-configuration-recorder-status')
      .then((r) => r.ConfigurationRecordersStatus.some((s) => s.recording), (e) => { miss(`Lambda·ECS ${region}`, why(e)) })
    if (recording === undefined) return
    if (!recording) return miss(`Lambda·ECS ${region}`, 'AWS Config 기록이 꺼져 있음')
    const query = (expression) => aws(profile, region, 'configservice', 'select-resource-config', '--expression', expression)
      .then((r) => r.Results.map(JSON.parse))
    await query("SELECT resourceName, configuration.role WHERE resourceType = 'AWS::Lambda::Function'")
      .then((r) => r.forEach((f) => add('Lambda', f.resourceName, f.configuration?.role)), (e) => miss(`Lambda ${region}`, why(e)))
    await query("SELECT resourceName, resourceId, configuration.TaskRoleArn, configuration.ExecutionRoleArn WHERE resourceType = 'AWS::ECS::TaskDefinition'")
      .then((r) => r.forEach((t) => {
        const name = (t.resourceId || t.resourceName).split('/').at(-1)
        if (t.configuration?.TaskRoleArn) add('ECS', name, t.configuration.TaskRoleArn)
        if (t.configuration?.ExecutionRoleArn) add('ECS', `${name} (실행 역할)`, t.configuration.ExecutionRoleArn)
      }), (e) => miss(`ECS ${region}`, why(e)))
  }))
  // 읽는 도중 누가 IAM을 바꾸면 Role에는 붙어 있는데 정책 내용은 없을 수 있다. 그대로 계산하면 '권한 없음'이 된다.
  const readable = new Set(g.Policies.filter((p) => p.PolicyVersionList.some((v) => v.IsDefaultVersion)).map((p) => p.Arn))
  const groups = Object.fromEntries(g.GroupDetailList.map((x) => [x.GroupName, x]))
  for (const x of [...g.UserDetailList, ...g.RoleDetailList]) {
    const attached = [x, ...list(x.GroupList).map((n) => groups[n])].flatMap((y) => list(y?.AttachedManagedPolicies).map((p) => p.PolicyArn))
    const lost = [...attached, x.PermissionsBoundary?.PermissionsBoundaryArn].filter((a) => a && !readable.has(a))
    if (lost.length) unread.set(x.Arn, lost.map((a) => a.split('/').at(-1)).join(', '))
  }
  const raw = structuredClone(g)
  for (const [l, k] of [['UserDetailList', 'UserPolicyList'], ['GroupDetailList', 'GroupPolicyList'], ['RoleDetailList', 'RolePolicyList']])
    for (const x of g[l]) for (const p of x[k] ?? []) p.PolicyDocument = enc(p.PolicyDocument)
  for (const r of g.RoleDetailList) r.AssumeRolePolicyDocument = enc(r.AssumeRolePolicyDocument)
  for (const p of g.Policies) {
    p.PolicyVersionList = p.PolicyVersionList.filter((v) => v.IsDefaultVersion)
    for (const v of p.PolicyVersionList) v.Document = enc(v.Document)
  }
  await AuthorizationDetailsSync.execute(id, 'us-east-1', { accountId: id, partition: 'aws' }, store, undefined, {
    clientPool: { client: () => ({ send: async () => ({ ...g, IsTruncated: false }) }) }, workerPool: null, writeOnly: false,
  })
  accounts.push({ id, alias })
  return raw
}
const read = await Promise.all(opt.profiles.split(',').map((p) => readAccount(p).catch((e) => {
  notRead.push({ account: p, what: '계정 전체', reason: why(e) })
})))
if (!accounts.length) { console.error(notRead); process.exit(1) }

// ---------- 2. 계산 ----------
const configFile = join(dir, 'iam-collect.json')
writeFileSync(configFile, JSON.stringify({ iamCollectVersion: '0.1.244', storage }))
const configs = await loadCollectConfigs([configFile])
const client = await getCollectClient(configs, 'aws')
// 계정이 하나라도 빠지면 계정을 넘는 경로를 못 찾고도 안전하다고 나온다
const stored = await client.allAccounts()
if (accounts.some((a) => !stored.includes(a.id))) throw new Error(`저장한 계정을 다시 읽지 못함: ${accounts.map((a) => a.id)} 중 ${stored.join(', ') || '없음'}`)

/** 와일드카드가 든 두 문자열이 같은 문자열을 가리킬 수 있는가 */
function overlap(a, b) {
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
const details = (action) => cached(action, async () => {
  const [s, n] = action.split(':')
  const d = await iamActionDetails(s, n).catch(() => null)
  if (!d) return null
  const arns = await Promise.all(d.resourceTypes.map(async (t) =>
    (await iamResourceTypeDetails(s, t.name).catch(() => null))?.arn.replace(/\$\{[^}]*\}/g, '*') ?? '*'))
  return { level: d.accessLevel, arns }
})
/** 정책에 적혀 있어도 그 작업이 쓸 수 없는 리소스면 권한이 아니다 */
const usable = (d, r) => /^\*+$/.test(r) || !d || d.arns.some((a) => {
  const [x, y] = [r.split(':'), a.split(':')]
  if (x.length < 6 || y.length < 6) return overlap(r, a)
  return overlap(x.slice(5).join(':'), y.slice(5).join(':')) && [0, 1, 2, 3, 4].every((i) => overlap(x[i], y[i]))
})
const allActions = new Map()
for (const s of await iamServiceKeys()) for (const n of await iamActionsForService(s)) {
  const key = `${s}|${(await details(`${s}:${n}`))?.level}`
  allActions.set(key, (allActions.get(key) ?? 0) + 1)
}
const total = [...allActions.values()].reduce((a, b) => a + b)

// 역할을 넘겨받아 실행해 주는 서비스와, 그때 필요한 작업
// ponytail: 대표적인 7개만. 전체 목록은 pathfinding.cloud, 놓친 경로가 나오면 추가
const RUNS = {
  'cloudformation.amazonaws.com': ['cloudformation:CreateStack'],
  'lambda.amazonaws.com': ['lambda:CreateFunction', 'lambda:InvokeFunction'],
  'ec2.amazonaws.com': ['ec2:RunInstances'],
  'ecs-tasks.amazonaws.com': ['ecs:RegisterTaskDefinition', 'ecs:RunTask'],
  'codebuild.amazonaws.com': ['codebuild:CreateProject', 'codebuild:StartBuild'],
  'glue.amazonaws.com': ['glue:CreateJob', 'glue:StartJobRun'],
  'states.amazonaws.com': ['states:CreateStateMachine', 'states:StartExecution'],
}
/** iam:PassedToService 조건이 이 서비스를 허용하는가: 'yes' | 'cond'(다른 조건이 더 있음) | null */
function passedTo(condition, service) {
  let rest = false
  for (const [op, keys] of Object.entries(condition ?? {})) for (const [key, want] of Object.entries(keys)) {
    if (key.toLowerCase() === 'iam:passedtoservice' && /^(ForAnyValue:)?String(Equals|Like)(IfExists|IgnoreCase)?$/i.test(op)) {
      if (!list(want).some((w) => overlap(w, service))) return null
    } else rest = true
  }
  return rest ? 'cond' : 'yes'
}

async function permissions(arn) {
  const policy = await principalCan(client, { principal: arn })
  const groups = new Map()
  const anywhere = new Set()
  for (const st of list(policy.Statement)) {
    if (st.Effect !== 'Allow') continue
    const condition = conditionOf(st)
    const conditional = !!condition
    for (const action of list(st.Action)) {
      const d = await details(action)
      const on = st.NotResource ? ['(제외 목록 외 전부)'] : list(st.Resource).filter((r) => usable(d, r))
      if (!on.length) continue
      if (!conditional && on.includes('*')) anywhere.add(action.toLowerCase())
      const service = action.split(':')[0]
      const level = d?.level ?? 'Unknown'
      const key = JSON.stringify([service, level, on, condition])
      if (!groups.has(key)) groups.set(key, { service, level, resources: on, conditional, condition, actions: [] })
      groups.get(key).actions.push(action.split(':')[1])
    }
  }
  const allows = (action, target) => {
    const [service, name] = action.split(':')
    const hit = [...groups.values()].filter((c) => c.service === service && c.actions.includes(name) && (!target || c.resources.some((r) => overlap(r, target))))
    return hit.length ? hit.map((c) => c.condition) : null
  }
  const pass = Object.entries(RUNS).flatMap(([service, needs]) => needs.every((a) => allows(a)) ? [service] : [])
  const passTo = (role) => pass.filter((service) => role.trusts.some((t) => t.kind === 'Service' && t.who === service))
    .map((service) => ({ service, conditions: allows('iam:PassRole', role.arn)?.map((c) => passedTo(c, service)) }))
    .filter((x) => x.conditions?.some(Boolean))
    .map((x) => ({ service: x.service, conditional: !x.conditions.includes('yes') }))
  const can = [...groups.values()].map(({ condition, ...c }) => ({ ...c }))
  for (const c of can) if (c.actions.length === allActions.get(`${c.service}|${c.level}`)) c.actions = ['*']
  const broad = anywhere.size > total * 0.9
  return { can, passTo, anywhere, broad, admin: broad && anywhere.has('iam:attachrolepolicy'), denies: list(policy.Statement).filter((s) => s.Effect === 'Deny') }
}

const ESCALATE = ['iam:attachrolepolicy', 'iam:attachuserpolicy', 'iam:putrolepolicy', 'iam:putuserpolicy', 'iam:createpolicyversion', 'iam:updateassumerolepolicy', 'iam:addusertogroup', 'iam:createaccesskey']
const SECRETS = ['secretsmanager:getsecretvalue', 'ssm:getparameter', 'ssm:getparameters', 'ssm:getparametersbypath']
const powersOf = (p) => p.admin ? ['admin'] : [
  p.broad && 'broad',
  ESCALATE.some((a) => p.anywhere.has(a)) && 'escalate',
  p.anywhere.has('iam:passrole') && 'passrole',
  SECRETS.some((a) => p.anywhere.has(a)) && 'secrets',
].filter(Boolean)

const { RULES, GROUPS } = JSON.parse(readFileSync(new URL('./rules.json', import.meta.url), 'utf8'))
const own = new Set(accounts.map((a) => a.id))
const accountOf = (p) => /^\d{12}$/.test(p) ? p : p.split(':')[4]
const principals = []
const passTo = new Map()
for (const g of read.filter(Boolean)) for (const x of [...g.UserDetailList, ...g.RoleDetailList]) {
  const p = await permissions(x.Arn)
  const node = {
    arn: x.Arn, type: x.RoleName ? 'role' : 'user', name: x.RoleName ?? x.UserName, account: x.Arn.split(':')[4],
    serviceLinked: x.Path.startsWith('/aws-service-role/'), created: x.CreateDate, lastUsed: x.RoleLastUsed?.LastUsedDate,
    policies: [...x.AttachedManagedPolicies.map((a) => a.PolicyName), ...(x.RolePolicyList ?? x.UserPolicyList ?? []).map((a) => `${a.PolicyName} (인라인)`)],
    groups: x.GroupList, boundary: x.PermissionsBoundary?.PermissionsBoundaryArn,
    trusts: [], powers: powersOf(p), can: p.admin ? [] : p.can, denies: p.denies, recent: assumed[x.Arn],
  }
  for (const st of x.RoleName ? list(x.AssumeRolePolicyDocument.Statement) : []) {
    if (st.Effect !== 'Allow') continue
    for (const [kind, who] of st.Principal === '*' ? [['AWS', '*']] : Object.entries(st.Principal ?? {}))
      for (const w of list(who)) node.trusts.push({ kind, who: w, condition: conditionOf(st) })
  }
  passTo.set(x.Arn, p.passTo)
  principals.push(node)
}
// 역할 → 역할: 신뢰 정책과 호출자 권한을 모두 따진다
const hops = []
for (const r of principals.filter((p) => p.trusts.some((t) => t.kind === 'AWS'))) {
  await whoCan(configs, 'aws', { resource: r.arn, resourceAccount: r.account, actions: ['sts:AssumeRole'], workerThreads: 0 })
    .then((w) => list(w.allowed).forEach((a) => principals.some((p) => p.arn === a.principal) && a.principal !== r.arn &&
      hops.push({ how: 'assume', from: a.principal, to: r.arn, conditional: !!a.conditions })), (e) => notRead.push({ account: r.account, what: `${r.name}로 넘어올 수 있는 주체`, reason: why(e) }))
}

for (const p of principals.filter((p) => !p.serviceLinked && !p.powers.includes('admin')))
  for (const r of principals.filter((r) => r.type === 'role' && r.account === p.account && r !== p))
    for (const { service, conditional } of passTo.get(p.arn)(r)) hops.push({ how: 'pass', service, from: p.arn, to: r.arn, conditional })

/** 관리자(또는 IAM을 마음대로 바꿀 수 있는 주체)까지 가장 짧은 경로 */
const strongest = new Set(principals.filter((p) => p.powers.includes('admin') || p.powers.includes('escalate')).map((p) => p.arn))
function pathToAdmin(start) {
  for (const allowConditional of [false, true]) {
    const seen = new Set([start])
    let paths = [[]]
    while (paths.length) {
      const next = []
      for (const path of paths) for (const h of hops) {
        if (h.from !== (path.at(-1)?.to ?? start) || seen.has(h.to) || (h.conditional && !allowConditional)) continue
        seen.add(h.to)
        if (strongest.has(h.to)) return [...path, h]
        next.push([...path, h])
      }
      paths = next
    }
  }
}

const findings = []
for (const p of principals) {
  if (p.serviceLinked && !unread.has(p.arn)) continue
  const add = (severity, rule, evidence, key = evidence) => findings.push({ id: `${rule}|${p.arn}|${key ?? ''}`, severity, rule, principal: p.arn, text: RULES[rule].title, evidence })
  if (!strongest.has(p.arn)) p.path = pathToAdmin(p.arn)
  const attached = compute.filter((c) => c.role === p.arn)
  const servers = attached.length ? `연결된 컴퓨트: ${attached.map((c) => c.name).join(', ')}` : undefined
  const outside = p.trusts.filter((t) => t.kind === 'AWS' && t.who !== '*' && !own.has(accountOf(t.who)))
  const strong = p.path || ['admin', 'broad', 'escalate'].some((w) => p.powers.includes(w))
  const open = outside.some((t) => !t.condition) || p.trusts.some((t) => t.who === '*' && !t.condition)
  if (unread.has(p.arn)) add('높음', 'policy-unread', unread.get(p.arn))
  for (const w of p.powers) add(w !== 'secrets' && (attached.length || open) ? '높음' : '중간', `power-${w}`, servers, '')
  if (p.path) add(attached.length || open ? '높음' : '중간', 'path-admin', `${p.path.length}단계${p.path.some((h) => h.conditional) ? ', 조건이 맞을 때' : ''}`, '')
  for (const t of p.trusts) {
    if (t.who === '*') add(t.condition ? '중간' : '높음', 'trust-anyone', t.condition ? '조건 있음' : '조건 없음')
    else if (outside.includes(t)) add(!t.condition ? (strong ? '높음' : '중간') : strong ? '중간' : '낮음', t.condition ? 'trust-external-cond' : 'trust-external', t.who)
    else if (t.kind === 'Federated' && t.who.includes('token.actions.githubusercontent.com') && !JSON.stringify(t.condition ?? '').includes(':sub')) add('높음', 'trust-github', t.who)
  }
  const callers = new Set(hops.filter((h) => h.how === 'assume' && h.to === p.arn).map((h) => h.from)).size
  if (callers >= 5) add(strong ? '중간' : '낮음', 'many-callers', `${callers}개`, '')
  if (p.type === 'role' && Date.now() - new Date(p.created) > 90 * day && !(Date.now() - new Date(p.lastUsed ?? 0) < 90 * day))
    add('낮음', 'unused', p.lastUsed ? `마지막 사용 ${p.lastUsed.slice(0, 10)}` : '사용 기록 없음', '')
}

// ---------- 3. 쓰기 ----------
const rank = { 높음: 0, 중간: 1, 낮음: 2 }
findings.sort((a, b) => rank[a.severity] - rank[b.severity] || a.id.localeCompare(b.id))
const prevDir = readdirSync(outRoot).sort().filter((d) => join(outRoot, d) < dir && existsSync(join(outRoot, d, 'findings.json'))).at(-1)
const prev = prevDir && JSON.parse(readFileSync(join(outRoot, prevDir, 'findings.json')))
// 이번에 읽은 계정끼리만 비교한다. 못 읽은 계정이 '해결됨'으로 보이면 안 된다.
const same = (f) => own.has(f.principal.split(':')[4]) && prev.accounts.some((a) => a.id === f.principal.split(':')[4])
const changes = prev && {
  since: prevDir,
  added: findings.filter((f) => same(f) && !prev.findings.some((o) => o.id === f.id)).map((f) => f.id),
  resolved: prev.findings.filter((o) => same(o) && !findings.some((f) => f.id === o.id)),
}
const limits = [
  'SCP·RCP는 반영하지 않음: 실제로는 막힌 권한이 가능하다고 나올 수 있음',
  '버킷·KMS 키 같은 리소스 쪽 정책은 반영하지 않음: 거기서만 허용한 접근은 빠짐',
  '시크릿·IAM 변경·PassRole 표시는 대상 제한과 조건이 없는 권한만 셈',
  '관리자까지의 경로는 assume과 PassRole(서비스 7종)만 따짐: 서버에 접속하거나 기존 Lambda 코드를 바꾸는 길은 빠짐',
  '최근 assume 횟수는 읽은 리전의 7일치 CloudTrail 기록만 셈',
]
const head = { generatedAt: new Date().toISOString(), accounts, regions, notRead, limits }
const write = (name, text) => writeFileSync(join(dir, name), text, { mode: 0o600 })
write('findings.json', JSON.stringify({ ...head, changes, counts: { principals: principals.length, compute: compute.length, high: findings.filter((f) => f.severity === '높음').length, all: findings.length }, findings }, null, 1))
const map = { ...head, rules: RULES, groups: GROUPS, changes, findings, compute, principals, hops }
write('map.json', JSON.stringify(map))
write('map.html', readFileSync(new URL('./view.html', import.meta.url), 'utf8').replace('/*DATA*/null', () => JSON.stringify(map).replace(/</g, '\\u003c')))
console.log(`계정 ${accounts.length} · 역할·사용자 ${principals.length} · 컴퓨트 ${compute.length} · 확인할 것 ${findings.length} (높음 ${findings.filter((f) => f.severity === '높음').length})`)
for (const n of notRead) console.log(`못 읽음: ${n.account} ${n.what}: ${n.reason}`)
console.log(`사람: ${join(dir, 'map.html')}\n에이전트: ${join(dir, 'findings.json')}`)
