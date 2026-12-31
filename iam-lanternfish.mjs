#!/usr/bin/env node
// 여러 AWS 계정의 IAM을 읽어 사람용 map.html, 에이전트용 findings.json·map.json을 만든다.
// AWS 호출은 aws CLI의 읽기 명령뿐이다. 환경변수 값이 응답에 담기는 API(lambda list-functions,
// ecs describe-task-definition)는 부르지 않는다.
import { execFile } from 'node:child_process'
import { existsSync, mkdirSync, readFileSync, readdirSync, renameSync, writeFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { join, resolve } from 'node:path'
import { parseArgs, promisify } from 'node:util'
import { iamActionDetails, iamActionsForService, iamResourceTypeDetails, iamServiceKeys } from '@actsecurity/iam-data'
import { LANGS, TEXT, asIs, joined, say } from './text.mjs'
import { irsaOf, openTrust } from './trust.mjs'
import { getCollectClient, loadCollectConfigs, principalCan, whoCan } from '@actsecurity/iam-lens'
// ponytail: iam-collect 내부 파일을 직접 부른다. 버전을 올릴 때 이 두 줄이 깨질 수 있다.
// 설치 위치에 따라 node_modules가 다른 곳에 있으므로 Node가 찾은 경로를 기준으로 한다.
const collect = import.meta.resolve('@actsecurity/iam-collect')
const { AuthorizationDetailsSync } = await import(new URL('syncs/iam/authorizationDetails.js', collect))
const { createStorageClient } = await import(new URL('persistence/util.js', collect))

const OPTIONS = {
  profiles: { type: 'string', default: 'default' },
  regions: { type: 'string', default: 'ap-northeast-2,us-east-1' },
  out: { type: 'string', default: 'out' },
  lang: { type: 'string', default: 'ko' },
  help: { type: 'boolean', short: 'h', default: false },
}
// 옵션을 읽다가 난 오류도 고른 언어로 알려야 해서 먼저 찾아 둔다
const asked = [...process.argv.join(' ').matchAll(/--lang[= ](\w+)/g)].at(-1)?.[1]
const lang = LANGS.includes(asked) ? asked : OPTIONS.lang.default
function stop(message) {
  console.error(message[lang])
  process.exit(1)
}
const seeHelp = (message) => joined([message, say('cli.see-help')], ' ')
function options() {
  try {
    return parseArgs({ options: OPTIONS }).values
  } catch (e) {
    const name = e.message.match(/'([^' ]+)/)?.[1] ?? ''
    const what = { ERR_PARSE_ARGS_UNKNOWN_OPTION: 'unknown-option', ERR_PARSE_ARGS_UNEXPECTED_POSITIONAL: 'positional' }[e.code] ?? 'bad-value'
    stop(seeHelp(say(`cli.${what}`, { name })))
  }
}
const opt = options()
if (opt.help) { console.log(say('cli.help', Object.fromEntries(Object.entries(OPTIONS).map(([k, o]) => [k, o.default])))[lang]); process.exit(0) }
if (!LANGS.includes(opt.lang)) stop(seeHelp(say('cli.bad-value', { name: `--lang ${opt.lang}` })))
const names = (text) => text.split(',').map((s) => s.trim()).filter(Boolean)
const run = promisify(execFile)
const day = 864e5
const list = (v) => (v == null ? [] : Array.isArray(v) ? v : [v])
const NO_CLI = say('cli.no-aws', { url: 'https://docs.aws.amazon.com/cli/latest/userguide/getting-started-install.html' })
/** 두 언어 문구를 담은 오류 */
const told = (text) => Object.assign(new Error(text.ko), { text })
const aws = async (profile, region, ...args) => {
  const { stdout } = await run('aws', [...args, '--profile', profile, '--region', region, '--output', 'json'], { maxBuffer: 2 ** 30 }).catch((e) => {
    if (e.code === 'ENOENT') throw told(NO_CLI)
    if (/SSO session|SSO Token|token from sso/i.test(e.stderr)) throw told(say('cli.sso-expired', { profile: /^[\w.@-]+$/.test(profile) ? profile : `'${profile}'` }))
    if (/ExpiredToken/.test(e.stderr)) throw told(say('cli.key-expired', { profile }))
    throw e
  })
  return JSON.parse(stdout || 'null')
}
/** 빈 Condition({} 또는 {"StringEquals": {}})은 조건이 없는 것과 같다 */
const conditionOf = (st) => Object.values(st.Condition ?? {}).some((keys) => Object.keys(keys).length) ? st.Condition : undefined
const why = (e) => e.text ?? asIs(String(e.stderr || e.message).trim().split('\n').at(-1).slice(0, 200))

// ---------- 1. 읽기 ----------
const regions = names(opt.regions)
const profiles = names(opt.profiles)
if (!profiles.length || !regions.length) stop(seeHelp(say('cli.empty-list')))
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
// 설치 폴더는 읽기 전용일 수 있고 업데이트하면 지워지므로 사용자 캐시 폴더에 둔다
const cacheRoot = process.env.XDG_CACHE_HOME || { darwin: join(homedir(), 'Library', 'Caches'), win32: process.env.LOCALAPPDATA }[process.platform] || join(homedir(), '.cache')
const cache = join(cacheRoot, 'iam-lanternfish')
mkdirSync(cache, { recursive: true })
const enc = (d) => d && encodeURIComponent(JSON.stringify(d))

/** AWS 관리형 정책의 한 버전은 내용이 바뀌지 않으므로 받아 두고 계속 쓴다 */
async function managedPolicy(profile, p) {
  const file = join(cache, `${p.Arn.split(':policy/')[1].replaceAll('/', '_')}.${p.DefaultVersionId}.json`)
  if (existsSync(file)) return JSON.parse(readFileSync(file, 'utf8'))
  const doc = (await aws(profile, regions[0], 'iam', 'get-policy-version', '--policy-arn', p.Arn, '--version-id', p.DefaultVersionId)).PolicyVersion.Document
  // 두 번 동시에 돌려도 쓰다 만 파일을 읽지 않게, 다 쓴 뒤에 제자리로 옮긴다
  const part = `${file}.${process.pid}`
  writeFileSync(part, JSON.stringify(doc))
  renameSync(part, file)
  return doc
}

/** AWS Config가 이 리소스 유형을 기록하는가. 기록 방식은 모든 유형, 고른 유형만, 일부 제외 셋이다. */
function records(group, type) {
  const strategy = group?.recordingStrategy?.useOnly
  if (strategy === 'EXCLUSION_BY_RESOURCE_TYPES') return !list(group.exclusionByResourceTypes?.resourceTypes).includes(type)
  if (strategy === 'INCLUSION_BY_RESOURCE_TYPES' || !group?.allSupported) return list(group?.resourceTypes).includes(type)
  return true
}

/** 한 리전의 EKS Pod Identity 연결 전부. 목록 API는 Role을 주지 않아서 하나씩 물어야 한다. */
async function podIdentities(profile, region) {
  const eks = (...args) => aws(profile, region, 'eks', ...args)
  const { clusters } = await eks('list-clusters')
  const queue = (await Promise.all(clusters.map((cluster) =>
    eks('list-pod-identity-associations', '--cluster-name', cluster, '--query', 'associations[].associationId').then((ids) => list(ids).map((id) => ({ cluster, id })))))).flat()
  const found = []
  await Promise.all(Array.from({ length: 8 }, async () => {
    for (let q; (q = queue.pop());) found.push({ cluster: q.cluster, ...await eks('describe-pod-identity-association', '--cluster-name', q.cluster, '--association-id', q.id,
      '--query', 'association.{ns:namespace,sa:serviceAccount,role:roleArn,target:targetRoleArn}') })
  }))
  return found
}

async function readAccount(profile) {
  const id = (await aws(profile, regions[0], 'sts', 'get-caller-identity')).Account
  const miss = (what, reason) => notRead.push({ account: id, what: typeof what === 'string' ? asIs(what) : what, reason })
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
    // note: 이름 뒤에 붙는 설명(실행 역할 등). 문구는 text.json의 compute.*
    const add = (type, name, role, note) => compute.push({ id: [type, id, region, name, note].filter(Boolean).join(':'), type, name, note, account: id, region, role })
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
          if (list(r).length >= CAP) miss(say('miss.events', { event, region }), say('miss.events-cap', { n: CAP }))
        }, (e) => miss(say('miss.events', { event, region }), why(e)))
    // 이 서비스를 신뢰하는 Role이 없으면 이어질 것도 없으므로 묻지 않는다
    if (g.RoleDetailList.some((x) => list(x.AssumeRolePolicyDocument.Statement).some((st) => list(st.Principal?.Service).includes('pods.eks.amazonaws.com'))))
      await podIdentities(profile, region).then((all) => all.forEach((a) => {
        add('EKS', `${a.ns}/${a.sa} (${a.cluster})`, a.role)
        if (a.target) add('EKS', `${a.ns}/${a.sa} (${a.cluster})`, a.target, 'target')
      }), (e) => miss(`EKS Pod Identity ${region}`, why(e)))
    const recording = await aws(profile, region, 'configservice', 'describe-configuration-recorder-status')
      .then((r) => r.ConfigurationRecordersStatus.some((s) => s.recording), (e) => { miss(say('miss.lambda-ecs', { region }), why(e)) })
    if (recording === undefined) return
    if (!recording) return miss(say('miss.lambda-ecs', { region }), say('miss.config-off'))
    // 기록하지 않는 유형은 0개로 나온다. 정말 없는 것과 구별되게 알린다. 전에 기록해 둔 것이 있을 수 있어 묻기는 한다.
    await aws(profile, region, 'configservice', 'describe-configuration-recorders').then((r) => {
      for (const [name, type] of [['Lambda', 'AWS::Lambda::Function'], ['ECS', 'AWS::ECS::TaskDefinition']])
        if (!r.ConfigurationRecorders.some((x) => records(x.recordingGroup, type))) miss(`${name} ${region}`, say('miss.config-type', { type }))
    }, (e) => miss(say('miss.lambda-ecs', { region }), say('miss.config-scope', { reason: why(e) })))
    const query = (expression) => aws(profile, region, 'configservice', 'select-resource-config', '--expression', expression)
      .then((r) => r.Results.map(JSON.parse))
    await query("SELECT resourceName, configuration.role WHERE resourceType = 'AWS::Lambda::Function'")
      .then((r) => r.forEach((f) => add('Lambda', f.resourceName, f.configuration?.role)), (e) => miss(`Lambda ${region}`, why(e)))
    await query("SELECT resourceName, resourceId, configuration.TaskRoleArn, configuration.ExecutionRoleArn WHERE resourceType = 'AWS::ECS::TaskDefinition'")
      .then((r) => r.forEach((t) => {
        const name = (t.resourceId || t.resourceName).split('/').at(-1)
        if (t.configuration?.TaskRoleArn) add('ECS', name, t.configuration.TaskRoleArn)
        if (t.configuration?.ExecutionRoleArn) add('ECS', name, t.configuration.ExecutionRoleArn, 'execution')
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
const read = await Promise.all(profiles.map((p) => readAccount(p).catch((e) => {
  notRead.push({ account: p, what: say('miss.account'), reason: why(e) })
})))
if (!accounts.length) stop(notRead.some((n) => n.reason === NO_CLI) ? NO_CLI : joined(notRead.map((n) => say('cli.not-read', n)), '\n'))

// ---------- 2. 계산 ----------
const configFile = join(dir, 'iam-collect.json')
writeFileSync(configFile, JSON.stringify({ iamCollectVersion: '0.1.244', storage }))
const configs = await loadCollectConfigs([configFile])
const client = await getCollectClient(configs, 'aws')
// 계정이 하나라도 빠지면 계정을 넘는 경로를 못 찾고도 안전하다고 나온다
const stored = await client.allAccounts()
if (accounts.some((a) => !stored.includes(a.id))) stop(say('cli.store-lost', { all: accounts.map((a) => a.id).join(', '), found: stored.join(', ') || '-' }))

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
  const templates = await Promise.all(d.resourceTypes.map(async (t) => (await iamResourceTypeDetails(s, t.name).catch(() => null))?.arn ?? '*'))
  return { level: d.accessLevel, templates, arns: templates.map((t) => t.replace(/\$\{[^}]*\}/g, '*')) }
})
/** ARN을 콜론 6칸으로 나눈다. 와일드카드는 칸을 넘지 않고, 모자란 칸은 AWS가 *로 채운다. */
const fields = (arn) => {
  const f = arn === '*' ? [] : arn.split(':')
  return [0, 1, 2, 3, 4, 5].map((i) => i === 5 && f.length > 5 ? f.slice(5).join(':') : f[i] ?? '*')
}
const arnOverlap = (a, b) => { const y = fields(b); return fields(a).every((x, i) => overlap(x, y[i])) }
/** 정책에 적혀 있어도 그 작업이 쓸 수 없는 리소스면 권한이 아니다 */
const usable = (d, r) => /^\*+$/.test(r) || !d || d.arns.some((a) => arnOverlap(r, a))
// 어떤 정책에도 적혀 있지 않을 이름. 이 이름까지 허용하면 그 종류를 전부 허용한 것이다.
const ANY_NAME = '\u0001'.repeat(64)
/**
 * pattern이 그 계정에 있는 이 종류의 리소스를 전부 가리키는가.
 * 리전 하나의 전부도 전부로 본다. 제외 목록과 Deny를 볼 때(strict)는 모든 리전이어야 한다.
 */
function coversAll(pattern, template, principal, strict) {
  if (/^\*+$/.test(pattern)) return true
  if (template === '*') return false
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

/** 조건부 Deny나 값을 모르는 정책 변수 때문에 되는지 확신할 수 없는 권한에 붙이는 조건 */
const UNSURE = { Unknown: { 'policy-variable-or-deny': [] } }
async function permissions(arn) {
  const policy = await principalCan(client, { principal: arn })
  const groups = new Map()
  const scoped = new Map() // 작업 → 그 작업이 든 묶음
  const anywhere = new Set() // 대상 제한 없이, 조건도 없이 허용된 작업
  const maybe = new Map() // 대상 제한은 없지만 조건이 붙은 작업 → 조건
  const denies = list(policy.Statement).filter((s) => s.Effect === 'Deny')
  // 대부분의 Role에는 Deny가 없거나 몇 개뿐이다. 작업마다 모두 훑지 않게 작업별로 모아 둔다.
  const deniesOf = Object.groupBy(denies.flatMap((s) => list(s.Action).map((a) => [a, s])), ([a]) => a)
  const whole = (d, st, strict) => (d?.templates.length ? d.templates : ['*']).filter((t) => st.NotResource
    ? !list(st.NotResource).some((r) => coversAll(r, t, arn, !strict)) : list(st.Resource).some((r) => coversAll(r, t, arn, strict)))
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
      if (all.some((t) => !denied.includes(t))) conditional ? maybe.set(action, condition) : anywhere.add(action)
      const service = action.split(':')[0]
      const level = d?.level ?? 'Unknown'
      const same = JSON.stringify([service, level, !!st.NotResource, on, condition])
      if (!groups.has(same)) groups.set(same, { service, level, resources: list(on), except: !!st.NotResource, conditional, condition, actions: [] })
      groups.get(same).actions.push(action.split(':')[1])
      scoped.set(action, [...list(scoped.get(action)), groups.get(same)])
    }
  }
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
  const pass = Object.entries(RUNS).flatMap(([service, needs]) => needs.every((a) => allows(a)) ? [service] : [])
  const passTo = (role) => pass.filter((service) => role.trusts.some((t) => t.kind === 'Service' && t.who === service))
    .map((service) => ({ service, conditions: allows('iam:PassRole', role.arn)?.map((c) => passedTo(c, service)) }))
    .filter((x) => x.conditions?.some(Boolean))
    .map((x) => ({ service: x.service, conditional: !x.conditions.includes('yes') }))
  const can = [...groups.values()].map(({ condition, ...c }) => ({ ...c }))
  for (const c of can) if (c.actions.length === allActions.get(`${c.service}|${c.level}`)) c.actions = ['*']
  const broad = anywhere.size > total * 0.9
  const admin = broad && anywhere.has('iam:AttachRolePolicy')
  // 조건이 맞을 때만 관리자이거나, 조건이 맞을 때만 IAM을 마음대로 바꿀 수 있다
  const some = new Set([...anywhere, ...maybe.keys()])
  const only = ESCALATE.filter((a) => !anywhere.has(a) && maybe.has(a))
  const ifCondition = !admin && ((some.size > total * 0.9 && some.has('iam:AttachRolePolicy')) || only.length)
    ? [...new Set((only.length ? only : [...maybe.keys()]).flatMap((a) => Object.values(maybe.get(a)).flatMap(Object.keys)))] : null
  return { can, passTo, allows, scopes, anywhere, broad, admin, ifCondition, denies }
}

// 대상 제한이 없으면 관리자가 될 수 있는 IAM 작업. pathfinding.cloud의 IAM 경로와 비교해 채웠다.
const ESCALATE = ['iam:AttachRolePolicy', 'iam:AttachUserPolicy', 'iam:AttachGroupPolicy', 'iam:PutRolePolicy', 'iam:PutUserPolicy', 'iam:PutGroupPolicy',
  'iam:CreatePolicyVersion', 'iam:SetDefaultPolicyVersion', 'iam:UpdateAssumeRolePolicy', 'iam:AddUserToGroup',
  'iam:CreateAccessKey', 'iam:CreateLoginProfile', 'iam:UpdateLoginProfile']
const SECRETS = ['secretsmanager:GetSecretValue', 'ssm:GetParameter', 'ssm:GetParameters', 'ssm:GetParametersByPath']
const powersOf = (p) => p.admin ? ['admin'] : [
  p.broad && 'broad',
  ESCALATE.some((a) => p.anywhere.has(a)) && 'escalate',
  p.ifCondition && !ESCALATE.some((a) => p.anywhere.has(a)) && 'admin-cond',
  p.anywhere.has('iam:PassRole') && 'passrole',
  SECRETS.some((a) => p.anywhere.has(a)) && 'secrets',
].filter(Boolean)

// 화면에 나오는 순서. 이름과 설명은 text.json의 rule.*
const ORDER = [
  'policy-unread',
  'power-admin', 'power-admin-cond', 'power-broad', 'power-secrets',
  'path-admin', 'power-raise', 'power-escalate', 'power-passrole',
  'trust-anyone', 'trust-external', 'trust-github', 'trust-oidc', 'trust-eks', 'trust-external-cond',
  'many-callers', 'unused',
]
const RULES = Object.fromEntries(ORDER.map((r) => [r, { title: TEXT[`rule.${r}.title`], why: TEXT[`rule.${r}.why`], tag: TEXT[`rule.${r}.tag`] }]))
const own = new Set(accounts.map((a) => a.id))
const accountOf = (p) => /^\d{12}$/.test(p) ? p : p.split(':')[4]
const principals = []
const perms = new Map()
const raw = new Map() // 사용자·Role ARN → { x: 원본, groups: 속한 그룹, all: 그 계정의 그룹 전체 }
const versions = new Map() // 고객 관리형 정책 ARN → 버전 수
for (const g of read.filter(Boolean)) for (const p of g.Policies) versions.set(p.Arn, p.PolicyVersionList.length)
for (const g of read.filter(Boolean)) for (const x of [...g.UserDetailList, ...g.RoleDetailList]) {
  const p = await permissions(x.Arn)
  const node = {
    arn: x.Arn, type: x.RoleName ? 'role' : 'user', name: x.RoleName ?? x.UserName, account: x.Arn.split(':')[4],
    serviceLinked: x.Path.startsWith('/aws-service-role/'), created: x.CreateDate, lastUsed: x.RoleLastUsed?.LastUsedDate,
    policies: [...x.AttachedManagedPolicies.map((a) => ({ name: a.PolicyName })), ...(x.RolePolicyList ?? x.UserPolicyList ?? []).map((a) => ({ name: a.PolicyName, inline: true }))],
    groups: x.GroupList, boundary: x.PermissionsBoundary?.PermissionsBoundaryArn,
    trusts: [], powers: powersOf(p), can: p.admin ? [] : p.can, denies: p.denies, recent: assumed[x.Arn],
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
      hops.push({ how: 'assume', from: a.principal, to: r.arn, conditional: !!a.conditions })), (e) => notRead.push({ account: r.account, what: say('miss.callers', { name: r.name }), reason: why(e) }))
}

for (const p of principals.filter((p) => !p.serviceLinked && !p.powers.includes('admin')))
  for (const r of principals.filter((r) => r.type === 'role' && r.account === p.account && r !== p))
    for (const { service, conditional } of perms.get(p.arn).passTo(r)) hops.push({ how: 'pass', service, from: p.arn, to: r.arn, conditional })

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
  for (const allowConditional of [false, true]) {
    const edit = editWithin(p, allowConditional)
    if (allowConditional && ifCondition) raise(p, say('evidence.condition-keys', { keys: ifCondition.join(', ') }), true)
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
for (const p of undecided().filter((p) => !pathToAdmin(p.arn))) {
  const [edit, isConditional] = [false, true].map((c) => [editWithin(p, c), c]).find(([e]) => e) ?? []
  if (edit) raise(p, editText(p, edit), isConditional)
}

const computeName = (c) => {
  const name = c.name === '*' ? say('compute.all-pods') : c.name
  return c.note ? joined([name, ' (', say(`compute.${c.note}`), ')'], '') : typeof name === 'string' ? asIs(name) : name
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
  const attached = compute.filter((c) => c.role === p.arn)
  const servers = attached.length ? say('evidence.compute', { names: joined(attached.map(computeName), ', ') }) : undefined
  const outside = p.trusts.filter((t) => t.kind === 'AWS' && t.who !== '*' && !own.has(accountOf(t.who)))
  const strong = p.path || strongest.has(p.arn) || p.powers.includes('broad')
  const opened = new Map(p.trusts.map((t) => [t, openTrust(t)]).filter(([, o]) => o))
  const open = opened.size > 0 || outside.some((t) => !t.condition) || p.trusts.some((t) => t.who === '*' && !t.condition)
  if (unread.has(p.arn)) add('high', 'policy-unread', unread.get(p.arn))
  for (const w of p.powers) {
    const cause = ['raise', 'admin-cond'].includes(w) ? raised[p.arn] : undefined
    add(w !== 'secrets' && (attached.length || open) ? 'high' : 'medium', `power-${w}`, cause || servers ? joined([cause, servers].filter(Boolean), ' · ') : undefined, '')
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
}

// ---------- 3. 쓰기 ----------
const rank = { high: 0, medium: 1, low: 2 }
findings.sort((a, b) => rank[a.severity] - rank[b.severity] || a.id.localeCompare(b.id))
const prevDir = readdirSync(outRoot).sort().filter((d) => join(outRoot, d) < dir && existsSync(join(outRoot, d, 'findings.json'))).at(-1)
const prev = prevDir && JSON.parse(readFileSync(join(outRoot, prevDir, 'findings.json')))
// 한국어만 있던 때의 결과도 비교할 수 있게 지금 이름으로 바꾼다
const OLD = { 높음: 'high', 중간: 'medium', 낮음: 'low', '조건 없음': 'open', '조건 있음': 'conditional' }
if (prev) prev.findings = prev.findings.map((f) => ({ ...f, severity: OLD[f.severity] ?? f.severity, id: f.id.replace(/(?<=\|)조건 [없있]음$/, (k) => OLD[k]) }))
// 이번에 읽은 계정끼리만 비교한다. 못 읽은 계정이 '해결됨'으로 보이면 안 된다.
const same = (f) => own.has(f.principal.split(':')[4]) && prev.accounts.some((a) => a.id === f.principal.split(':')[4])
const changes = prev && {
  since: prevDir,
  added: findings.filter((f) => same(f) && !prev.findings.some((o) => o.id === f.id)).map((f) => f.id),
  resolved: prev.findings.filter((o) => same(o) && !findings.some((f) => f.id === o.id)),
}
const limits = ['scp', 'resource-policy', 'unconditional', 'paths', 'irsa', 'oidc', 'trail'].map((k) => say(`limit.${k}`))
const head = { generatedAt: new Date().toISOString(), lang, accounts, regions, notRead, limits }
const high = findings.filter((f) => f.severity === 'high').length
const write = (name, text) => writeFileSync(join(dir, name), text, { mode: 0o600 })
write('findings.json', JSON.stringify({ ...head, changes, counts: { principals: principals.length, compute: compute.length, high, all: findings.length }, findings }, null, 1))
const map = { ...head, rules: RULES, text: Object.fromEntries(Object.entries(TEXT).filter(([k]) => /^(view|compute)\./.test(k))), changes, findings, compute, principals, hops }
write('map.json', JSON.stringify(map))
write('map.html', readFileSync(new URL('./view.html', import.meta.url), 'utf8').replace('/*DATA*/null', () => JSON.stringify(map).replace(/</g, '\\u003c')))
console.log(say('cli.summary', { accounts: accounts.length, principals: principals.length, compute: compute.length, all: findings.length, high })[lang])
for (const n of notRead) console.log(say('cli.not-read', n)[lang])
console.log(say('cli.files', { html: join(dir, 'map.html'), json: join(dir, 'findings.json') })[lang])
